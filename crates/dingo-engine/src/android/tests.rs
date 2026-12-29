//! End-to-end tests of the Android data channel on a developer host.
//!
//! A Unix datagram socketpair stands in for the VPN TUN fd: one end is handed
//! to [`AndroidEngine`] as the `OwnedFd`, the test holds the other and speaks
//! raw IPv4/IPv6 packets over it, exactly like the kernel would. Everything
//! behind the fd is real: lwIP, meow-dns, meow tunnel, DIRECT dials to local
//! listeners. Only `VpnService.protect` is a stub (it exists only on Android).

use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use std::str::FromStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::*;
use crate::routing::{DINGO_TUN_DNS_V4, DINGO_TUN_DNS_V6, DINGO_TUN_IPV4, DINGO_TUN_IPV6};
use crate::test_util::{
    ENGINE_TEST_LOCK, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, build_tcp_packet,
    build_udp_packet, is_router_solicitation, parse_packet, test_home,
};

const YAML_V4: &str = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
proxies:
  - name: p1
    type: direct
rules:
  - MATCH,p1
"#;

const YAML_V6: &str = r#"
mode: rule
ipv6: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
proxies:
  - name: p1
    type: direct
rules:
  - MATCH,p1
"#;

/// The shared per-process meow home (see `test_util::test_home`); engine
/// tests cannot each choose one because meow fixes it on first use.
struct TempHome(PathBuf);

impl TempHome {
    fn new() -> Self {
        Self(test_home().to_path_buf())
    }
}

/// The test side of the fake TUN.
struct Peer {
    sock: tokio::net::UnixDatagram,
}

impl Peer {
    async fn send(&self, pkt: &[u8]) {
        self.sock.send(pkt).await.expect("send packet to engine");
    }

    /// Next packet from the engine, or `None` after `dur`.
    async fn recv(&self, dur: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let received = timeout(dur, async {
            loop {
                let n = self.sock.recv(&mut buf).await?;
                if !is_router_solicitation(&buf[..n]) {
                    return std::io::Result::Ok(n);
                }
            }
        });
        let n = received.await.ok()?.ok()?;
        buf.truncate(n);
        Some(buf)
    }
}

struct Harness {
    rt: tokio::runtime::Runtime,
    peer: Peer,
    engine: AndroidEngine,
    protect_calls: Arc<AtomicUsize>,
    _home: TempHome,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

fn counting_protect() -> (ProtectFn, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    (
        Arc::new(move |_fd| {
            c.fetch_add(1, Ordering::SeqCst);
            true
        }),
        calls,
    )
}

fn start_harness(yaml: &str) -> Harness {
    let guard = ENGINE_TEST_LOCK.blocking_lock();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (engine_end, peer_end) = UnixDatagram::pair().unwrap();
    peer_end.set_nonblocking(true).unwrap();
    let peer = {
        let _g = rt.enter();
        Peer {
            sock: tokio::net::UnixDatagram::from_std(peer_end).unwrap(),
        }
    };
    let home = TempHome::new();
    let (protect, protect_calls) = counting_protect();
    let engine = AndroidEngine::start_inner(
        yaml,
        OwnedFd::from(engine_end),
        &home.0,
        protect,
        Platform::Host,
    )
    .expect("engine starts");
    Harness {
        rt,
        peer,
        engine,
        protect_calls,
        _home: home,
        _guard: guard,
    }
}

fn dns_query(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
    let mut q = Message::new(id, MessageType::Query, OpCode::Query);
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_str(domain).unwrap(), qtype));
    q.to_vec().unwrap()
}

fn fake_ip_of(resp: &[u8]) -> std::net::Ipv4Addr {
    let msg = Message::from_vec(resp).expect("valid DNS reply");
    assert_eq!(msg.answers.len(), 1, "one answer: {msg:?}");
    match &msg.answers[0].data {
        RData::A(ip) => std::net::Ipv4Addr::from(*ip),
        other => panic!("expected A, got {other:?}"),
    }
}

/// Send a UDP DNS query for `domain` to `dns` from `src` over the fd and
/// return the DNS payload of the reply (asserting the reply's addressing).
async fn udp_dns_roundtrip(
    peer: &Peer,
    src: SocketAddr,
    dns: SocketAddr,
    domain: &str,
    id: u16,
) -> Vec<u8> {
    peer.send(&build_udp_packet(
        src,
        dns,
        &dns_query(domain, RecordType::A, id),
    ))
    .await;
    loop {
        let pkt = peer
            .recv(Duration::from_secs(5))
            .await
            .expect("DNS reply over the fd");
        let Some(p) = parse_packet(&pkt) else {
            continue;
        };
        if p.proto == 17 && p.src == dns && p.dst == src {
            return p.payload;
        }
    }
}

/// Minimal TCP client over the fake TUN, enough to drive lwIP's server side.
struct TcpClient<'a> {
    peer: &'a Peer,
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl<'a> TcpClient<'a> {
    async fn connect(peer: &'a Peer, src: SocketAddr, dst: SocketAddr) -> Self {
        let isn = 1000;
        peer.send(&build_tcp_packet(src, dst, isn, 0, TCP_SYN, &[]))
            .await;
        loop {
            let pkt = peer
                .recv(Duration::from_secs(5))
                .await
                .expect("SYN-ACK from lwIP");
            let Some(p) = parse_packet(&pkt) else {
                continue;
            };
            if p.proto == 6 && p.src == dst && p.dst == src && p.flags & TCP_SYN != 0 {
                assert!(p.flags & TCP_ACK != 0, "SYN-ACK flags {:#x}", p.flags);
                assert_eq!(p.ack, isn + 1);
                let mut c = Self {
                    peer,
                    src,
                    dst,
                    seq: isn + 1,
                    ack: p.seq.wrapping_add(1),
                };
                c.send_ack().await;
                return c;
            }
        }
    }

    async fn send_ack(&mut self) {
        let pkt = build_tcp_packet(self.src, self.dst, self.seq, self.ack, TCP_ACK, &[]);
        self.peer.send(&pkt).await;
    }

    async fn send(&mut self, data: &[u8]) {
        let pkt = build_tcp_packet(
            self.src,
            self.dst,
            self.seq,
            self.ack,
            TCP_PSH | TCP_ACK,
            data,
        );
        self.peer.send(&pkt).await;
        self.seq = self.seq.wrapping_add(data.len() as u32);
    }

    /// Read until at least `want` payload bytes arrived (acking them), or
    /// until the server closes. Returns what was received.
    async fn recv_at_least(&mut self, want: usize, dur: Duration) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + dur;
        let mut out = Vec::new();
        while out.len() < want {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(pkt) = self.peer.recv(left).await else {
                break;
            };
            let Some(p) = parse_packet(&pkt) else {
                continue;
            };
            if p.proto != 6 || p.src != self.dst || p.dst != self.src {
                continue;
            }
            if p.seq != self.ack && !p.payload.is_empty() {
                // Retransmission / out of order: re-ack what we have.
                self.send_ack().await;
                continue;
            }
            if !p.payload.is_empty() {
                self.ack = self.ack.wrapping_add(p.payload.len() as u32);
                out.extend_from_slice(&p.payload);
                self.send_ack().await;
            }
            if p.flags & TCP_FIN != 0 {
                self.ack = self.ack.wrapping_add(1);
                self.send_ack().await;
                break;
            }
        }
        out
    }

    /// Wait until the engine closes the flow (FIN or RST).
    async fn expect_closed(&mut self, dur: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + dur;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(pkt) = self.peer.recv(left).await else {
                return false;
            };
            let Some(p) = parse_packet(&pkt) else {
                continue;
            };
            if p.proto == 6
                && p.src == self.dst
                && p.dst == self.src
                && p.flags & (TCP_FIN | TCP_RST) != 0
            {
                return true;
            }
        }
    }
}

fn tun_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(DINGO_TUN_IPV4.addr()), 40001)
}

fn tun_v6() -> SocketAddr {
    SocketAddr::new(IpAddr::V6(DINGO_TUN_IPV6.addr()), 40002)
}

/// The JNI layer keeps the engine in a global `Mutex<Option<AndroidEngine>>`,
/// which needs `Send`; `Sync` lets it sit behind an `RwLock`/`Arc` as well.
#[test]
fn android_engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<AndroidEngine>();
    assert_send_sync::<ProtectFn>();
}

#[test]
fn inspect_config_reports_tun_params_without_starting_anything() {
    let v4 = AndroidEngine::inspect_config(YAML_V4).unwrap();
    assert!(!v4.ipv6);
    assert_eq!(v4.fake_ip_range, "28.0.0.0/8");
    assert_eq!(v4.tun.mtu, 1400);
    assert_eq!(v4.tun.ipv4_address, DINGO_TUN_IPV4.addr());
    assert_eq!(v4.tun.ipv4_prefix, 30);
    assert_eq!(v4.tun.ipv4_dns, DINGO_TUN_DNS_V4);
    assert_eq!(v4.tun.ipv6_address, None);
    assert_eq!(v4.tun.ipv6_dns, None);

    let v6 = AndroidEngine::inspect_config(YAML_V6).unwrap();
    assert!(v6.ipv6);
    assert_eq!(v6.tun.ipv6_address, Some(DINGO_TUN_IPV6.addr()));
    assert_eq!(v6.tun.ipv6_prefix, 126);
    assert_eq!(v6.tun.ipv6_dns, Some(DINGO_TUN_DNS_V6));

    assert!(AndroidEngine::inspect_config("external-ui: /etc/passwd\n").is_err());
}

/// A closed fd is observed as EOF on the other end of a stream socketpair.
fn stream_pair() -> (OwnedFd, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    // Set before the engine can close its end: macOS refuses setsockopt on a
    // socket whose peer is already gone.
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    (OwnedFd::from(a), b)
}

fn assert_peer_saw_eof(mut peer: UnixStream) {
    use std::io::Read;
    let mut sent = Vec::new();
    peer.read_to_end(&mut sent)
        .expect("engine must close its fd end");
    assert!(sent.is_empty() || is_router_solicitation(&sent), "{sent:?}");
}

#[cfg(not(target_os = "android"))]
#[test]
fn start_refuses_non_android_hosts_and_still_closes_the_fd() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (fd, peer) = stream_pair();
    let (protect, _) = counting_protect();
    let err = AndroidEngine::start(YAML_V4, fd, &home.0, protect).unwrap_err();
    assert!(err.contains("only runs on Android"), "{err}");
    assert_peer_saw_eof(peer);
}

#[test]
fn invalid_yaml_and_bad_home_close_the_fd_and_release_the_engine_slot() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (protect, _) = counting_protect();

    let (fd, peer) = stream_pair();
    let err = AndroidEngine::start_inner(
        "external-ui: /etc/passwd\n",
        fd,
        &home.0,
        Arc::clone(&protect),
        Platform::Host,
    )
    .unwrap_err();
    assert!(err.contains("external-ui"), "{err}");
    assert_peer_saw_eof(peer);

    // Relative home.
    let (fd, peer) = stream_pair();
    let err = AndroidEngine::start_inner(
        YAML_V4,
        fd,
        Path::new("relative/dir"),
        Arc::clone(&protect),
        Platform::Host,
    )
    .unwrap_err();
    assert!(err.contains("absolute"), "{err}");
    assert_peer_saw_eof(peer);

    // World-writable home.
    {
        use std::os::unix::fs::PermissionsExt;
        let open = std::env::temp_dir().join(format!("dingo-open-home-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let (fd, peer) = stream_pair();
        let err =
            AndroidEngine::start_inner(YAML_V4, fd, &open, Arc::clone(&protect), Platform::Host)
                .unwrap_err();
        assert!(err.contains("world-writable"), "{err}");
        assert_peer_saw_eof(peer);
        let _ = std::fs::remove_dir_all(&open);
    }

    // A second, different home is refused (meow fixes it process-wide on first
    // use) instead of silently reading/writing the first one.
    {
        let other = std::env::temp_dir().join(format!("dingo-other-home-{}", uuid::Uuid::new_v4()));
        let (fd, peer) = stream_pair();
        let err =
            AndroidEngine::start_inner(YAML_V4, fd, &other, Arc::clone(&protect), Platform::Host)
                .unwrap_err();
        assert!(err.contains("already fixed"), "{err}");
        assert_peer_saw_eof(peer);
        let _ = std::fs::remove_dir_all(&other);
    }

    // The slot was released by every failed start: a good start now works.
    let (fd, peer) = stream_pair();
    let mut e = AndroidEngine::start_inner(YAML_V4, fd, &home.0, protect, Platform::Host).unwrap();
    e.stop().unwrap();
    assert_peer_saw_eof(peer);
}

#[test]
fn a_host_that_cannot_protect_sockets_refuses_to_start() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (fd, peer) = stream_pair();
    let refuse: ProtectFn = Arc::new(|_| false);
    let err = AndroidEngine::start_inner(YAML_V4, fd, &home.0, refuse, Platform::Host).unwrap_err();
    assert!(err.contains("protect"), "{err}");
    assert_peer_saw_eof(peer);

    // A panicking callback is also a refusal, not an unwind through the engine.
    let (fd, peer) = stream_pair();
    let boom: ProtectFn = Arc::new(|_| panic!("host bug"));
    let err = AndroidEngine::start_inner(YAML_V4, fd, &home.0, boom, Platform::Host).unwrap_err();
    assert!(err.contains("panicked"), "{err}");
    assert_peer_saw_eof(peer);
}

#[test]
fn start_and_stop_reject_async_runtime_callers() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (protect, _) = counting_protect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (fd, peer) = stream_pair();
    let err = rt.block_on(async {
        AndroidEngine::start_inner(YAML_V4, fd, &home.0, protect, Platform::Host).unwrap_err()
    });
    assert!(err.contains("async runtime"), "{err}");
    assert_peer_saw_eof(peer);
}

#[test]
fn dns_is_answered_in_tun_over_ipv4_and_ipv6_with_one_stable_fake_ip() {
    let mut h = start_harness(YAML_V6);
    assert!(
        h.protect_calls.load(Ordering::SeqCst) >= 1,
        "probe socket protected"
    );
    assert!(h.engine.is_running());
    assert!(h.engine.ipv6_enabled());

    let dns_v4 = SocketAddr::new(IpAddr::V4(DINGO_TUN_DNS_V4), 53);
    let dns_v6 = SocketAddr::new(IpAddr::V6(DINGO_TUN_DNS_V6), 53);

    let (first, again, over_v6) = h.rt.block_on(async {
        let a = udp_dns_roundtrip(&h.peer, tun_v4(), dns_v4, "one.example.", 0x1001).await;
        let b = udp_dns_roundtrip(&h.peer, tun_v4(), dns_v4, "one.example.", 0x1002).await;
        let c = udp_dns_roundtrip(&h.peer, tun_v6(), dns_v6, "one.example.", 0x1003).await;
        (a, b, c)
    });
    let ip = fake_ip_of(&first);
    assert_eq!(ip.octets()[0], 28);
    assert_eq!(fake_ip_of(&again), ip, "same name keeps its fake IP");
    assert_eq!(
        fake_ip_of(&over_v6),
        ip,
        "IPv6 transport reaches the same resolver"
    );

    // A DNS query to ANY server on port 53 is hijacked (the host may hand out
    // other resolvers); it must never leave the device unanswered.
    let other = SocketAddr::from(([8, 8, 8, 8], 53));
    let reply = h.rt.block_on(udp_dns_roundtrip(
        &h.peer,
        tun_v4(),
        other,
        "two.example.",
        0x2001,
    ));
    assert_eq!(fake_ip_of(&reply).octets()[0], 28);

    let status = h.engine.status().unwrap();
    for key in [
        "uploaded",
        "downloaded",
        "connections",
        "flows",
        "activeTcp",
        "partial",
    ] {
        assert!(status.get(key).is_some(), "status key {key}: {status}");
    }
    h.engine.stop().unwrap();
    assert!(h.engine.status().is_err());
}

/// One length-prefixed DNS-over-TCP exchange through the fake TUN.
async fn tcp_dns_roundtrip(
    peer: &Peer,
    src: SocketAddr,
    dns: SocketAddr,
    domain: &str,
    id: u16,
) -> Vec<u8> {
    let mut c = TcpClient::connect(peer, src, dns).await;
    let q = dns_query(domain, RecordType::A, id);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    c.send(&framed).await;
    let mut got = c.recv_at_least(2, Duration::from_secs(5)).await;
    assert!(got.len() >= 2, "no framed DNS answer over TCP");
    let len = u16::from_be_bytes([got[0], got[1]]) as usize;
    while got.len() < 2 + len {
        got.extend(c.recv_at_least(1, Duration::from_secs(5)).await);
    }
    got[2..2 + len].to_vec()
}

#[test]
fn tcp_dns_is_answered_in_tun_over_ipv4_and_ipv6() {
    let mut h = start_harness(YAML_V6);
    let v4 = h.rt.block_on(tcp_dns_roundtrip(
        &h.peer,
        tun_v4(),
        SocketAddr::new(IpAddr::V4(DINGO_TUN_DNS_V4), 53),
        "tcp-dns.example.",
        0x3001,
    ));
    let v6 = h.rt.block_on(tcp_dns_roundtrip(
        &h.peer,
        tun_v6(),
        SocketAddr::new(IpAddr::V6(DINGO_TUN_DNS_V6), 53),
        "tcp-dns.example.",
        0x3002,
    ));
    let ip = fake_ip_of(&v4);
    assert_eq!(ip.octets()[0], 28);
    assert_eq!(fake_ip_of(&v6), ip, "same resolver behind both families");
    h.engine.stop().unwrap();
}

/// Spawn a TCP echo listener on `bind`; returns its address.
fn spawn_tcp_echo(rt: &tokio::runtime::Runtime, bind: &str) -> Option<SocketAddr> {
    let listener = rt.block_on(tokio::net::TcpListener::bind(bind)).ok()?;
    let addr = listener.local_addr().unwrap();
    rt.spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Some(addr)
}

#[test]
fn tcp_flows_relay_through_the_engine_over_ipv4_and_ipv6() {
    let mut h = start_harness(YAML_V6);
    for (bind, src) in [("127.0.0.1:0", tun_v4()), ("[::1]:0", tun_v6())] {
        let Some(echo) = spawn_tcp_echo(&h.rt, bind) else {
            eprintln!("no {bind} loopback; skipping");
            continue;
        };
        let got = h.rt.block_on(async {
            let mut c = TcpClient::connect(&h.peer, src, echo).await;
            c.send(b"hello through the tun").await;
            c.recv_at_least(21, Duration::from_secs(10)).await
        });
        assert_eq!(got, b"hello through the tun", "echo via {bind}");
    }
    let status = h.engine.status().unwrap();
    assert!(status["uploaded"].as_u64().unwrap() >= 21, "{status}");
    h.engine.stop().unwrap();
}

#[test]
fn udp_flows_relay_through_the_engine() {
    let mut h = start_harness(YAML_V6);
    for (bind, src) in [("127.0.0.1:0", tun_v4()), ("[::1]:0", tun_v6())] {
        let sock = match h.rt.block_on(tokio::net::UdpSocket::bind(bind)) {
            Ok(s) => Arc::new(s),
            Err(_) => {
                eprintln!("no {bind} loopback; skipping");
                continue;
            }
        };
        let echo = sock.local_addr().unwrap();
        let s2 = Arc::clone(&sock);
        h.rt.spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s2.recv_from(&mut buf).await {
                let _ = s2.send_to(&buf[..n], from).await;
            }
        });
        let reply = h.rt.block_on(async {
            h.peer.send(&build_udp_packet(src, echo, b"udp ping")).await;
            loop {
                let pkt = h
                    .peer
                    .recv(Duration::from_secs(10))
                    .await
                    .expect("UDP echo reply");
                let Some(p) = parse_packet(&pkt) else {
                    continue;
                };
                if p.proto == 17 && p.src == echo && p.dst == src {
                    return p.payload;
                }
            }
        });
        assert_eq!(reply, b"udp ping", "udp echo via {bind}");
    }
    h.engine.stop().unwrap();
}

#[test]
fn packets_to_the_tun_subnet_and_multicast_are_dropped_not_relayed() {
    let mut h = start_harness(YAML_V6);
    let victims = [
        SocketAddr::from(([198, 18, 0, 3], 4000)),
        SocketAddr::from(([224, 0, 0, 251], 5353)),
        SocketAddr::from(([255, 255, 255, 255], 137)),
    ];
    h.rt.block_on(async {
        for v in victims {
            h.peer.send(&build_udp_packet(tun_v4(), v, b"loop?")).await;
        }
        // Nothing may come back (no relay flow, no ICMP, no echo).
        assert!(h.peer.recv(Duration::from_millis(600)).await.is_none());
    });
    let status = h.engine.status().unwrap();
    assert_eq!(status["flows"].as_array().unwrap().len(), 0, "{status}");
    h.engine.stop().unwrap();
}

#[test]
fn reload_keeps_the_fd_and_fake_ip_pool_and_rejects_bad_yaml_atomically() {
    let mut h = start_harness(YAML_V4);
    let dns = SocketAddr::new(IpAddr::V4(DINGO_TUN_DNS_V4), 53);
    let first = h.rt.block_on(udp_dns_roundtrip(
        &h.peer,
        tun_v4(),
        dns,
        "keep.example.",
        0x4001,
    ));
    let ip = fake_ip_of(&first);

    // Bad YAML: rejected, tunnel untouched.
    assert!(h.engine.reload("external-ui: /etc/passwd\n").is_err());
    assert!(h.engine.reload("").is_err());
    assert!(!h.engine.ipv6_enabled());

    // Valid reload flips ipv6; same fake-ip-range keeps the pool.
    h.engine.reload(YAML_V6).expect("reload v6");
    assert!(h.engine.ipv6_enabled());
    let after = h.rt.block_on(udp_dns_roundtrip(
        &h.peer,
        tun_v4(),
        dns,
        "keep.example.",
        0x4002,
    ));
    assert_eq!(fake_ip_of(&after), ip, "fake IP survives reload");
    assert!(h.engine.is_running());

    // Diagnostics are opt-in and reported by status.
    h.engine.set_diagnostics(true);
    let st = h.engine.status().unwrap();
    assert!(st.get("connections").is_some());
    h.engine.stop().unwrap();
    assert!(
        h.engine.reload(YAML_V4).is_err(),
        "reload after stop is an error"
    );
}

#[test]
fn network_changed_tears_down_live_flows_so_apps_redial() {
    let mut h = start_harness(YAML_V4);
    let echo = spawn_tcp_echo(&h.rt, "127.0.0.1:0").expect("loopback");
    let (mut client, got) = h.rt.block_on(async {
        let mut c = TcpClient::connect(&h.peer, tun_v4(), echo).await;
        c.send(b"before").await;
        let got = c.recv_at_least(6, Duration::from_secs(10)).await;
        (c, got)
    });
    assert_eq!(got, b"before");
    assert_eq!(h.engine.status().unwrap()["activeTcp"], 1);

    h.engine.network_changed();

    let closed = h.rt.block_on(client.expect_closed(Duration::from_secs(10)));
    assert!(
        closed,
        "the flow must be closed toward the app after a network change"
    );

    // The engine keeps serving: a new flow works on the "new network".
    let got = h.rt.block_on(async {
        let mut c = TcpClient::connect(&h.peer, SocketAddr::new(tun_v4().ip(), 40050), echo).await;
        c.send(b"after").await;
        c.recv_at_least(5, Duration::from_secs(10)).await
    });
    assert_eq!(got, b"after");
    h.engine.stop().unwrap();
    // Idempotent no-op once stopped.
    h.engine.network_changed();
}

#[test]
fn a_dead_fd_is_reported_and_stop_then_start_reclaims_everything() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (protect, _) = counting_protect();

    // Generation 1 on a stream pair: closing the peer is EOF on the TUN fd.
    let (fd, peer) = stream_pair();
    let mut e1 =
        AndroidEngine::start_inner(YAML_V4, fd, &home.0, Arc::clone(&protect), Platform::Host)
            .unwrap();
    assert!(e1.is_running());
    drop(peer);

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while e1.data_channel_error().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let reason = e1
        .data_channel_error()
        .expect("EOF on the TUN fd is reported");
    assert!(!e1.is_running());
    let err = e1.status().unwrap_err();
    assert!(err.contains("TUN data channel closed"), "{err} / {reason}");
    assert!(e1.reload(YAML_V4).is_err());

    // A second engine cannot start until the first is stopped...
    let (fd2, peer2) = stream_pair();
    let err =
        AndroidEngine::start_inner(YAML_V4, fd2, &home.0, Arc::clone(&protect), Platform::Host)
            .unwrap_err();
    assert!(err.contains("already running"), "{err}");
    assert_peer_saw_eof(peer2);

    // ...and stop() reclaims (idempotently) so the reconnect works immediately.
    e1.stop().unwrap();
    e1.stop().unwrap();
    let (fd3, peer3) = stream_pair();
    let mut e2 =
        AndroidEngine::start_inner(YAML_V4, fd3, &home.0, Arc::clone(&protect), Platform::Host)
            .unwrap();
    assert!(e2.is_running());
    e2.stop().unwrap();
    assert_peer_saw_eof(peer3);

    // Drop of a running engine also stops it.
    let (fd4, peer4) = stream_pair();
    let e3 = AndroidEngine::start_inner(YAML_V4, fd4, &home.0, protect, Platform::Host).unwrap();
    drop(e3);
    assert_peer_saw_eof(peer4);
}

#[test]
fn rapid_reconnect_cycles_do_not_leak_the_fd_or_the_engine_slot() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (protect, _) = counting_protect();
    for i in 0..5 {
        let (fd, peer) = stream_pair();
        let mut e =
            AndroidEngine::start_inner(YAML_V4, fd, &home.0, Arc::clone(&protect), Platform::Host)
                .unwrap_or_else(|e| panic!("cycle {i}: {e}"));
        assert!(e.is_running(), "cycle {i}");
        e.stop().unwrap();
        assert_peer_saw_eof(peer);
    }
}

#[test]
fn only_stream_like_fds_are_accepted_as_the_tun() {
    let _g = ENGINE_TEST_LOCK.blocking_lock();
    let home = TempHome::new();
    let (protect, _) = counting_protect();
    let file = std::fs::File::open(home.0.as_path()).unwrap(); // a directory
    let err = AndroidEngine::start_inner(
        YAML_V4,
        OwnedFd::from(file),
        &home.0,
        protect,
        Platform::Host,
    )
    .unwrap_err();
    assert!(err.contains("TUN fd"), "{err}");
}
