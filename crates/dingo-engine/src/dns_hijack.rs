//! In-TUN DNS hijack for UDP `:53` and TCP `:53`.
//!
//! Answers all DNS traffic arriving on the Dingo TUN netstack (Wintun on
//! Windows, the `VpnService` fd on Android) directly in-process via
//! `meow_dns::DnsServer`, with zero host socket bindings (no `127.0.0.1:53` /
//! `[::1]:53`) and zero global OS DNS mutations.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::FutureExt;
use meow_dns::Resolver;
use meow_dns::server::{DnsServer, LocalAnswer, LocalResponse};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use tracing::{debug, warn};

/// Bounded concurrent async upstream DNS hijack tasks over UDP `:53`.
pub const UDP_HIJACK_IN_FLIGHT: usize = 64;

/// Bounded concurrent TCP `:53` DNS hijack sessions.
pub const TCP_HIJACK_IN_FLIGHT: usize = 32;

/// Maximum RFC 1035 TCP DNS message size accepted per frame.
const MAX_TCP_DNS_MESSAGE: usize = 4096;

/// Minimum DNS header size (RFC 1035 §4.1.1).
const MIN_DNS_HEADER: usize = 12;

/// Maximum pipelined/sequential queries handled on a single TCP `:53` stream.
const MAX_TCP_DNS_QUERIES_PER_CONN: usize = 16;

/// Per-query timeout for in-TUN upstream resolution.
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-frame I/O timeout for TCP `:53` read/write.
const TCP_DNS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// UDP reply tuple sent back into the lwIP netstack (`(payload, src, dst)`).
pub type UdpReplyMsg = (Vec<u8>, std::net::SocketAddr, std::net::SocketAddr);

/// Handle one UDP `:53` datagram entering the TUN device.
///
/// Locally decidable answers (hosts, Fake-IP synthesis, AAAA suppression when
/// IPv6 is off, warm cache hits, malformed/non-query drops) are served inline
/// without spending a permit or spawning a task. Upstream-bound queries run
/// under `permits` with a panic guard and timeout.
pub fn dispatch_udp_dns_query(
    data: Vec<u8>,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    resolver: Arc<Resolver>,
    reply_tx: &mpsc::Sender<UdpReplyMsg>,
    permits: &Arc<Semaphore>,
    dropped: &AtomicU64,
) {
    match DnsServer::try_answer_local(&data, &resolver) {
        LocalAnswer::Answer(LocalResponse { response, hook }) => {
            // Dingo never installs a `dns.nftset` answer hook, so there is no
            // deferred work to run; an installed one would need the blocking
            // pool and is dropped, never silently executed on this task.
            debug_assert!(hook.is_none(), "dns answer hooks are never installed");
            drop(hook);
            if reply_tx.try_send((response, dst, src)).is_err() {
                note_hijack_drop(dropped);
            }
            return;
        }
        LocalAnswer::Drop => return,
        LocalAnswer::Upstream => {}
    }

    match Arc::clone(permits).try_acquire_owned() {
        Ok(permit) => {
            let reply_tx = reply_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let fut = AssertUnwindSafe(timeout(
                    DNS_QUERY_TIMEOUT,
                    DnsServer::handle_query(&data, &resolver),
                ))
                .catch_unwind();
                match fut.await {
                    Ok(Ok(Ok(response))) => {
                        let _ = reply_tx.send((response, dst, src)).await;
                    }
                    Ok(Ok(Err(e))) => {
                        debug!("tun udp dns-hijack: unanswerable query: {e}");
                    }
                    Ok(Err(_)) => {
                        debug!("tun udp dns-hijack: upstream query timed out");
                    }
                    Err(_) => {
                        warn!("tun udp dns-hijack: query task panicked");
                    }
                }
            });
        }
        Err(_) => note_hijack_drop(dropped),
    }
}

fn note_hijack_drop(counter: &AtomicU64) {
    let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        warn!(
            "tun dns-hijack saturated: {n} responses dropped \
             ({UDP_HIJACK_IN_FLIGHT} in-flight cap or reply queue full)"
        );
    }
}

/// Handle a TCP `:53` DNS stream arriving on the TUN device (RFC 1035 §4.2.2
/// 2-byte big-endian length-prefixed framing).
///
/// Any `prefix` bytes already consumed during the post-handshake sniff window
/// are seamlessly prepended before reading further bytes from `stream`.
pub async fn handle_tcp_dns_stream<S>(mut stream: S, prefix: Vec<u8>, resolver: Arc<Resolver>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = PrefixedReader {
        prefix,
        pos: 0,
        inner: &mut stream,
    };

    for _ in 0..MAX_TCP_DNS_QUERIES_PER_CONN {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_DNS_IO_TIMEOUT, reader.read_exact(&mut len_buf)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => break,
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if !(MIN_DNS_HEADER..=MAX_TCP_DNS_MESSAGE).contains(&msg_len) {
            break;
        }

        let mut query = vec![0u8; msg_len];
        match timeout(TCP_DNS_IO_TIMEOUT, reader.read_exact(&mut query)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => break,
        }

        let response = match DnsServer::try_answer_local(&query, &resolver) {
            LocalAnswer::Answer(LocalResponse { response, hook }) => {
                debug_assert!(hook.is_none(), "dns answer hooks are never installed");
                drop(hook);
                Some(response)
            }
            LocalAnswer::Drop => None,
            LocalAnswer::Upstream => {
                match AssertUnwindSafe(timeout(
                    DNS_QUERY_TIMEOUT,
                    DnsServer::handle_query(&query, &resolver),
                ))
                .catch_unwind()
                .await
                {
                    Ok(Ok(Ok(resp))) => Some(resp),
                    Ok(Ok(Err(e))) => {
                        debug!("tun tcp dns-hijack: unanswerable query: {e}");
                        None
                    }
                    Ok(Err(_)) => {
                        debug!("tun tcp dns-hijack: upstream query timed out");
                        None
                    }
                    Err(_) => {
                        warn!("tun tcp dns-hijack: query task panicked");
                        None
                    }
                }
            }
        };

        let Some(resp) = response else {
            break;
        };
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            break;
        };

        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&resp_len.to_be_bytes());
        framed.extend_from_slice(&resp);

        let write_ok = timeout(TCP_DNS_IO_TIMEOUT, async {
            reader.inner.write_all(&framed).await?;
            reader.inner.flush().await
        })
        .await;
        if !matches!(write_ok, Ok(Ok(()))) {
            break;
        }
    }

    let _ = stream.shutdown().await;
}

struct PrefixedReader<'a, S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: &'a mut S,
}

impl<S: AsyncRead + Unpin> PrefixedReader<'_, S> {
    async fn read_exact(&mut self, mut dst: &mut [u8]) -> std::io::Result<()> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            dst = &mut dst[take..];
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
        }
        if !dst.is_empty() {
            self.inner.read_exact(dst).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use ipnet::IpNet;
    use meow_common::DnsMode;
    use meow_dns::fakeip::{MemoryStore, Pool, Skipper, SkipperMode};
    use meow_trie::DomainTrie;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::str::FromStr;

    fn fakeip_resolver(ipv6: bool) -> Arc<Resolver> {
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            false,
            ipv6,
        );
        let net: IpNet = "28.0.0.0/8".parse().unwrap();
        let pool = Pool::new(net, Arc::new(MemoryStore::new(1024))).expect("fakeip pool");
        resolver.set_fakeip_v4(Arc::new(pool));
        resolver.set_fakeip_skipper(Skipper::new(&[], SkipperMode::BlackList));
        Arc::new(resolver)
    }

    fn build_query(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        let q = Query::query(Name::from_str(domain).unwrap(), qtype);
        msg.add_query(q);
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn udp_hijack_answers_fake_ip_a_and_suppresses_aaaa_when_v6_off() {
        let resolver = fakeip_resolver(false);
        let (tx, mut rx) = mpsc::channel(8);
        let permits = Arc::new(Semaphore::new(UDP_HIJACK_IN_FLIGHT));
        let dropped = AtomicU64::new(0);
        let src: SocketAddr = "198.18.0.1:53001".parse().unwrap();
        let dst: SocketAddr = "198.18.0.2:53".parse().unwrap();

        let q_a = build_query("example.com.", RecordType::A, 0x1234);
        dispatch_udp_dns_query(q_a, src, dst, Arc::clone(&resolver), &tx, &permits, &dropped);

        let (resp_bytes, r_src, r_dst) = rx.recv().await.expect("A reply");
        assert_eq!(r_src, dst);
        assert_eq!(r_dst, src);
        let resp = Message::from_vec(&resp_bytes).expect("valid DNS reply");
        assert_eq!(resp.metadata.id, 0x1234);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            RData::A(ip) => {
                let octets = Ipv4Addr::from(*ip).octets();
                assert_eq!(octets[0], 28, "expected 28.0.0.0/8 fake IP, got {ip:?}");
                assert_eq!(
                    resolver
                        .reverse_lookup(IpAddr::V4(Ipv4Addr::from(*ip)))
                        .as_deref(),
                    Some("example.com")
                );
            }
            other => panic!("expected A record, got {other:?}"),
        }

        // AAAA query when ipv6=false must return NOERROR with empty answers.
        let q_aaaa = build_query("example.com.", RecordType::AAAA, 0x5678);
        dispatch_udp_dns_query(
            q_aaaa,
            src,
            dst,
            Arc::clone(&resolver),
            &tx,
            &permits,
            &dropped,
        );
        let (aaaa_bytes, _, _) = rx.recv().await.expect("AAAA reply");
        let aaaa_resp = Message::from_vec(&aaaa_bytes).expect("valid AAAA reply");
        assert_eq!(aaaa_resp.metadata.id, 0x5678);
        assert_eq!(
            aaaa_resp.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert!(aaaa_resp.answers.is_empty());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn tcp_hijack_answers_length_prefixed_queries_including_split_prefix() {
        let resolver = fakeip_resolver(false);
        let (mut client, server) = tokio::io::duplex(4096);

        let q1 = build_query("tcp-dns.example.org.", RecordType::A, 0x1111);
        let q2 = build_query("second.example.org.", RecordType::A, 0x2222);

        let mut frame1 = Vec::with_capacity(2 + q1.len());
        frame1.extend_from_slice(&(q1.len() as u16).to_be_bytes());
        frame1.extend_from_slice(&q1);

        // Simulate post-handshake sniff window having already read the first 5 bytes.
        let prefix = frame1[..5].to_vec();
        let rest_frame1 = frame1[5..].to_vec();

        let server_task = tokio::spawn(handle_tcp_dns_stream(server, prefix, Arc::clone(&resolver)));

        client.write_all(&rest_frame1).await.unwrap();
        let mut frame2 = Vec::with_capacity(2 + q2.len());
        frame2.extend_from_slice(&(q2.len() as u16).to_be_bytes());
        frame2.extend_from_slice(&q2);
        client.write_all(&frame2).await.unwrap();
        client.flush().await.unwrap();

        for (expected_id, expected_host) in
            [(0x1111, "tcp-dns.example.org"), (0x2222, "second.example.org")]
        {
            let mut lbuf = [0u8; 2];
            client.read_exact(&mut lbuf).await.unwrap();
            let len = u16::from_be_bytes(lbuf) as usize;
            let mut rbuf = vec![0u8; len];
            client.read_exact(&mut rbuf).await.unwrap();
            let msg = Message::from_vec(&rbuf).unwrap();
            assert_eq!(msg.metadata.id, expected_id);
            assert_eq!(msg.answers.len(), 1);
            match &msg.answers[0].data {
                RData::A(ip) => {
                    let v4 = Ipv4Addr::from(*ip);
                    assert_eq!(v4.octets()[0], 28);
                    assert_eq!(
                        resolver.reverse_lookup(IpAddr::V4(v4)).as_deref(),
                        Some(expected_host)
                    );
                }
                other => panic!("expected A record, got {other:?}"),
            }
        }

        drop(client);
        server_task.await.unwrap();
    }
}
