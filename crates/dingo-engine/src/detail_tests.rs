//! `meow_config::flow_detail` against real dials through meow's own tunnel.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use meow_common::conn_notes::ConnNotes;
use meow_common::{ConnType, MeowError, Metadata, Network};
use meow_config::flow_detail::{
    AppProtocol, Failure, ObservedStream, Reason, Stage, classify_dial_error, classify_relay_error,
    is_timeout_text, udp_app_protocol,
};
use meow_tunnel::Tunnel;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::netstack::relay_udp_flow;
use crate::stats::{EngineStatusPayload, TelemetryHub};

const GET: &[u8] = b"GET /secret-path HTTP/1.1\r\nHost: app.example.com\r\n\r\n";

async fn engine(yaml: &str) -> (Tunnel, Arc<TelemetryHub>) {
    engine_with_dead_nodes(yaml, &[]).await
}

async fn engine_with_dead_nodes(yaml: &str, dead: &[&str]) -> (Tunnel, Arc<TelemetryHub>) {
    // Debug builds need more than a test thread's stack to build this future inline.
    let config = Box::pin(meow_config::load_config_from_str(yaml))
        .await
        .unwrap();
    for name in dead {
        config.proxies[*name].health().set_alive(false);
    }
    let tunnel = Tunnel::new_with_slot(Arc::clone(&config.dns.resolver_slot));
    tunnel.set_mode(config.general.mode);
    tunnel.set_connection_notes(true);
    tunnel.update_routing(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
    );
    let hub = TelemetryHub::new();
    hub.attach_and_spawn_sampler(&tunnel, true);
    (tunnel, hub)
}

fn metadata(network: Network, dst: SocketAddr) -> Metadata {
    Metadata {
        network,
        conn_type: ConnType::Tun,
        src_ip: Some([198, 18, 0, 1].into()),
        src_port: 40000,
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        host: "app.example.com".into(),
        ..Default::default()
    }
}

/// Send `request` as an app would and hang up after `wait_reply` bytes.
async fn relay_tcp(tunnel: &Tunnel, dst: SocketAddr, request: &[u8], wait_reply: usize) {
    let (mut app, inbound) = tokio::io::duplex(65536);
    app.write_all(request).await.unwrap();
    let client = async {
        let mut reply = vec![0; wait_reply];
        let _ = app.read_exact(&mut reply).await;
        drop(app);
    };
    let relay = ConnNotes::scope(tunnel.inner().connection_notes(), async {
        let mut inbound = ObservedStream::new(inbound, &[]);
        Box::pin(meow_tunnel::route_inbound_tcp(
            tunnel.inner(),
            &mut inbound,
            metadata(Network::Tcp, dst),
            &[],
        ))
        .await;
    });
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(client, relay)
    })
    .await
    .unwrap();
}

/// [`relay_tcp`] on a fresh engine, returning the flow's `(row, diagnostic)`.
async fn run_tcp(
    tunnel: &Tunnel,
    hub: &TelemetryHub,
    dst: SocketAddr,
    request: &[u8],
    wait_reply: usize,
) -> (Value, Value) {
    relay_tcp(tunnel, dst, request, wait_reply).await;
    only_row(hub.snapshot_status(tunnel, true))
}

fn only_row(status: EngineStatusPayload) -> (Value, Value) {
    let status = serde_json::to_value(status).unwrap();
    assert_eq!(status["flows"].as_array().unwrap().len(), 1, "{status}");
    assert_eq!(status["connections"].as_array().unwrap().len(), 1);
    let (row, sample) = (status["flows"][0].clone(), status["connections"][0].clone());
    for field in ["id", "route", "detail"] {
        assert_eq!(row[field], sample[field], "both rows tell one story");
    }
    let text = sample.to_string();
    for secret in ["127.0.0.1", "secret", "os error", "Dingo ", "://"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    (row, sample)
}

/// Accept connections, read one chunk, answer `reply`, and hang up.
async fn server(reply: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = peer.read(&mut [0; 4096]).await;
                let _ = peer.write_all(reply).await;
            });
        }
    });
    addr
}

/// An HTTP proxy that demands credentials, and how many dials it got.
async fn refusing_proxy() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dials);
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = peer.read(&mut [0; 4096]).await;
                let _ = peer
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await;
            });
        }
    });
    (addr, dials)
}

/// An HTTP CONNECT proxy that relays to whatever it is asked for, and its dials.
async fn connect_proxy() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dials);
    tokio::spawn(async move {
        while let Ok((mut peer, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(peer.read_u8().await.unwrap());
                }
                let target = String::from_utf8(head).unwrap();
                let port = target
                    .split(' ')
                    .nth(1)
                    .unwrap()
                    .rsplit(':')
                    .next()
                    .unwrap();
                let mut upstream = TcpStream::connect(format!("127.0.0.1:{port}"))
                    .await
                    .unwrap();
                peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut peer, &mut upstream).await;
            });
        }
    });
    (addr, dials)
}

async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

fn http_node(name: &str, addr: SocketAddr) -> String {
    format!(
        "  - {{name: {name}, type: http, server: 127.0.0.1, port: {}}}\n",
        addr.port()
    )
}

#[tokio::test]
async fn a_direct_flow_reports_success_only_once_a_reply_arrived() {
    let (tunnel, hub) = engine("rules: ['MATCH,DIRECT']\n").await;
    let dst = server(b"hello").await;
    let (row, _) = run_tcp(&tunnel, &hub, dst, GET, 5).await;
    assert_eq!(row["status"], "closed");
    assert_eq!(
        row["detail"],
        json!({
            "success": true, "stage": "relay", "port": dst.port(), "appProtocol": "http",
            "proxyProtocol": "direct", "routeState": "confirmed", "node": "DIRECT",
        })
    );

    let (tunnel, hub) = engine("rules: ['MATCH,DIRECT']\n").await;
    let (row, _) = run_tcp(&tunnel, &hub, server(b"").await, GET, 1).await;
    assert_eq!(row["status"], "closed", "old servers know no other status");
    assert_eq!(row["detail"]["reason"], "noResponse");
    assert_eq!(row["detail"].get("success"), None);
}

#[tokio::test]
async fn a_refused_dial_and_a_rejected_flow_say_where_they_ended() {
    let (tunnel, hub) = engine("rules: ['MATCH,DIRECT']\n").await;
    let (row, _) = run_tcp(&tunnel, &hub, closed_port().await, GET, 1).await;
    assert_eq!(row["status"], "failed");
    assert_eq!(row["detail"]["success"], false);
    assert_eq!(row["detail"]["stage"], "dial");
    assert_eq!(row["detail"]["reason"], "connectionRefused");

    let (tunnel, hub) = engine(
        "proxy-groups:\n  - {name: Ads, type: select, proxies: [REJECT]}\nrules: ['MATCH,Ads']\n",
    )
    .await;
    let (row, _) = run_tcp(&tunnel, &hub, closed_port().await, GET, 1).await;
    assert_eq!(row["status"], "blocked");
    assert_eq!(row["detail"]["stage"], "routing");
    assert_eq!(row["detail"]["routeState"], "confirmed");
    assert_eq!(row["detail"]["group"], "Ads");
    assert_eq!(row["detail"].get("node"), None);
    assert_eq!(row["detail"].get("success"), None);
}

/// The chain is peeked before the dial, and flows dialing in between move the group
/// on. The detail must follow the dials the nodes really got.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn load_balanced_flows_name_the_nodes_they_dialed() {
    const FLOWS: usize = 60;
    let (good, good_dials) = connect_proxy().await;
    let (bad, bad_dials) = refusing_proxy().await;
    let yaml = format!(
        "proxies:\n{}{}proxy-groups:\n  - {{name: LB, type: load-balance, strategy: round-robin, \
         proxies: [good, bad], url: 'http://127.0.0.1:1/', interval: 0}}\nrules: ['MATCH,LB']\n",
        http_node("good", good),
        http_node("bad", bad),
    );
    let (tunnel, hub) = engine(&yaml).await;
    let dst = server(b"hello").await;
    let flows: Vec<_> = (0..FLOWS)
        .map(|_| {
            let tunnel = tunnel.clone();
            tokio::spawn(async move { relay_tcp(&tunnel, dst, GET, 5).await })
        })
        .collect();
    for flow in flows {
        flow.await.unwrap();
    }

    let status = serde_json::to_value(hub.snapshot_status(&tunnel, false)).unwrap();
    let mut named = [0, 0];
    for row in status["flows"].as_array().unwrap() {
        let detail = &row["detail"];
        assert_eq!(detail["group"], "LB");
        assert_eq!(detail["routeState"], "confirmed");
        assert_eq!(detail["proxyProtocol"], "http");
        if detail["node"] == "good" {
            named[0] += 1;
            assert_eq!(detail["success"], true);
        } else {
            named[1] += 1;
            assert_eq!(detail["node"], "bad");
            assert_eq!(detail["stage"], "handshake");
            assert_eq!(detail["reason"], "authFailed");
        }
    }
    assert_eq!(named[0] + named[1], FLOWS);
    assert_eq!(named[0], good_dials.load(Ordering::SeqCst));
    assert_eq!(named[1], bad_dials.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_group_without_a_usable_node_is_never_the_node() {
    let yaml = format!(
        "proxies:\n{}proxy-groups:\n  - {{name: LB, type: load-balance, proxies: [down], \
         url: 'http://127.0.0.1:1/', interval: 0}}\n  \
         - {{name: Outer, type: select, proxies: [LB]}}\nrules: ['MATCH,Outer']\n",
        http_node("down", closed_port().await),
    );
    let (tunnel, hub) = engine_with_dead_nodes(&yaml, &["down"]).await;
    let (row, sample) = run_tcp(&tunnel, &hub, closed_port().await, GET, 1).await;
    assert_eq!(row["status"], "failed");
    assert_eq!(sample["route"][0], "LB", "the legacy route keeps its order");
    let detail = &row["detail"];
    assert_eq!(detail["stage"], "routing");
    assert_eq!(detail["reason"], "noAvailableNodes");
    assert_eq!(detail["routeState"], "unresolved");
    assert_eq!(detail["group"], "Outer");
    assert_eq!(detail.get("node"), None);
    assert_eq!(detail.get("proxyProtocol"), None);
}

#[tokio::test]
async fn a_chained_node_is_named_instead_of_its_front_hop() {
    let yaml = format!(
        "proxies:\n{}  - {{name: exit, type: http, server: 127.0.0.1, port: {}, \
         dialer-proxy: front}}\nrules: ['MATCH,exit']\n",
        http_node("front", connect_proxy().await.0),
        connect_proxy().await.0.port(),
    );
    let (tunnel, hub) = engine(&yaml).await;
    let (row, _) = run_tcp(&tunnel, &hub, server(b"hello").await, GET, 5).await;
    assert_eq!(row["detail"]["node"], "exit");
    assert_eq!(row["detail"]["success"], true);
}

/// Relay one datagram and end the flow once `replies` came back or on silence.
async fn run_udp(yaml: &str, dst: SocketAddr, reply: bool) -> (Value, Value) {
    let (tunnel, hub) = engine(yaml).await;
    let (tx, rx) = mpsc::channel(4);
    let (reply_tx, mut reply_rx) = mpsc::channel(4);
    tx.send(b"ping".to_vec()).await.unwrap();
    let app = async {
        if reply {
            reply_rx.recv().await.unwrap();
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(tx);
    };
    let key = ("198.18.0.1:40000".parse().unwrap(), dst);
    let activity = Arc::new(AtomicU64::new(0));
    let flow = relay_udp_flow(
        &tunnel,
        &hub,
        rx,
        reply_tx,
        key,
        activity,
        Some(AppProtocol::Quic),
    );
    let _ = tokio::join!(flow, app);
    let status = serde_json::to_value(hub.snapshot_status(&tunnel, false)).unwrap();
    let row = status["flows"][0].clone();
    (row["detail"].clone(), row)
}

#[tokio::test]
async fn a_recycled_udp_flow_succeeded_only_with_a_reply() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = socket.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buf = [0; 64];
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        socket.send_to(&buf[..n], from).await.unwrap();
        socket
    });
    let rules =
        "proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules: ['MATCH,G']\n";
    let (detail, _) = run_udp(rules, dst, true).await;
    assert_eq!(
        detail,
        json!({
            "success": true, "stage": "relay", "port": dst.port(), "appProtocol": "quic",
            "proxyProtocol": "direct", "routeState": "confirmed", "group": "G", "node": "DIRECT",
        })
    );

    let _silent = echo.await.unwrap();
    let (detail, row) = run_udp(rules, dst, false).await;
    assert_eq!(row["status"], "closed");
    assert_eq!(detail["reason"], "noResponse");
    assert_eq!(detail.get("success"), None);
}

#[tokio::test]
async fn a_udp_flow_rejected_by_rule_dials_nothing() {
    let (detail, row) = run_udp("rules: ['MATCH,REJECT']\n", closed_port().await, false).await;
    assert_eq!(row["status"], "blocked");
    assert_eq!(detail["stage"], "routing");
    assert_eq!(detail.get("node"), None);
}

#[test]
fn errors_map_to_reasons_without_their_text() {
    let dial = |err| classify_dial_error(&err, Network::Tcp, false);
    let is = |stage, reason| Failure::new(stage, reason);
    for (err, expected) in [
        (
            MeowError::NoProxyAvailable,
            is(Stage::Routing, Reason::NoAvailableNodes),
        ),
        (
            MeowError::Proxy("no proxy available".into()),
            is(Stage::Routing, Reason::NoAvailableNodes),
        ),
        (
            MeowError::RelayHopFailed {
                hop: 1,
                source: Box::new(MeowError::NoProxyAvailable),
            },
            is(Stage::Routing, Reason::NoAvailableNodes),
        ),
        (
            MeowError::Dns("failed to resolve timeout.example.com".into()),
            is(Stage::Dns, Reason::DnsFailed),
        ),
        (
            MeowError::ProxyAuthFailed,
            is(Stage::Handshake, Reason::AuthFailed),
        ),
        (
            MeowError::Socks5ConnectFailed(5),
            is(Stage::Handshake, Reason::ConnectionRefused),
        ),
        (
            MeowError::Proxy("vless: tls handshake: bad record".into()),
            is(Stage::Handshake, Reason::TlsFailed),
        ),
        (
            MeowError::Io(ErrorKind::ConnectionReset.into()),
            is(Stage::Handshake, Reason::ConnectionReset),
        ),
        (
            MeowError::Io(ErrorKind::UnexpectedEof.into()),
            is(Stage::Handshake, Reason::ConnectionClosed),
        ),
        (
            MeowError::RelayHopFailed {
                hop: 1,
                source: Box::new(MeowError::Io(ErrorKind::UnexpectedEof.into())),
            },
            is(Stage::Handshake, Reason::ConnectionClosed),
        ),
        // A more specific text wins, and a failed write is no evidence of a hang-up.
        (
            MeowError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "tls handshake eof",
            )),
            is(Stage::Handshake, Reason::TlsFailed),
        ),
        (
            MeowError::Io(ErrorKind::BrokenPipe.into()),
            is(Stage::Handshake, Reason::Unknown),
        ),
        (
            MeowError::Io(ErrorKind::TimedOut.into()),
            is(Stage::Dial, Reason::Timeout),
        ),
        (
            MeowError::Io(ErrorKind::HostUnreachable.into()),
            is(Stage::Dial, Reason::NetworkUnreachable),
        ),
        (
            MeowError::Proxy("something else".into()),
            is(Stage::Dial, Reason::Unknown),
        ),
    ] {
        assert_eq!(dial(err), expected);
    }
    // Without a proxy there is no handshake to hang up in.
    assert_eq!(
        classify_dial_error(
            &MeowError::Io(ErrorKind::UnexpectedEof.into()),
            Network::Tcp,
            true
        ),
        is(Stage::Dial, Reason::Unknown)
    );
    // Once relaying, an end of stream is how connections normally finish.
    assert_eq!(
        classify_relay_error(&MeowError::Io(ErrorKind::UnexpectedEof.into()), false),
        is(Stage::Relay, Reason::Unknown)
    );
    assert_eq!(
        classify_dial_error(&MeowError::UdpNotSupported, Network::Udp, false),
        is(Stage::Dial, Reason::UdpUnsupported)
    );
    assert_eq!(
        classify_relay_error(&MeowError::Io(ErrorKind::BrokenPipe.into()), false),
        is(Stage::Relay, Reason::WriteFailed)
    );
    assert_eq!(
        classify_relay_error(&MeowError::Other("closed".into()), true),
        is(Stage::Relay, Reason::WriteFailed)
    );
    assert_eq!(
        classify_relay_error(&MeowError::Other("closed".into()), false),
        is(Stage::Relay, Reason::Unknown)
    );
}

/// Windows localizes OS messages; only the code is stable.
#[cfg(unix)]
#[test]
fn a_localized_message_is_read_by_its_os_code() {
    let text = |code| format!("IO error: 无法连接 (os error {code})");
    assert!(is_timeout_text(&text(libc::ETIMEDOUT)));
    assert!(!is_timeout_text(&text(libc::ECONNREFUSED)));
    assert_eq!(
        classify_dial_error(
            &MeowError::Other(text(libc::ECONNREFUSED)),
            Network::Tcp,
            true
        ),
        Failure::new(Stage::Dial, Reason::ConnectionRefused)
    );
}

fn client_hello(alpn: &[&[u8]]) -> Vec<u8> {
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    let mut extensions = vec![0, 43, 0, 3, 2, 3, 4];
    if !alpn.is_empty() {
        let list: Vec<u8> = alpn
            .iter()
            .flat_map(|name| [&[name.len() as u8], *name].concat())
            .collect();
        extensions.extend([0, 16, 0, list.len() as u8 + 2, 0, list.len() as u8]);
        extensions.extend(list);
    }
    hello.extend((extensions.len() as u16).to_be_bytes());
    hello.extend(extensions);
    let mut record = vec![0x16, 3, 1];
    record.extend((hello.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((hello.len() as u16).to_be_bytes());
    record.extend(hello);
    record
}

/// What the notes say after the client sent `chunks`.
async fn observed(chunks: &[&[u8]]) -> Option<String> {
    let notes = ConnNotes::new();
    ConnNotes::scope(Some(notes.clone()), async {
        let mut stream = ObservedStream::new(tokio::io::empty(), &[]);
        for chunk in chunks {
            stream.observe(chunk);
        }
    })
    .await;
    let last = notes.texts().pop()?;
    Some(last.rsplit(' ').next().unwrap().to_owned())
}

#[tokio::test]
async fn tcp_protocols_are_recognized_by_content_only() {
    let https = client_hello(&[b"h2", b"http/1.1"]);
    assert_eq!(observed(&[&https]).await.as_deref(), Some("https"));
    let bytes: Vec<&[u8]> = https.chunks(1).collect();
    assert_eq!(observed(&bytes).await.as_deref(), Some("https"));
    assert_eq!(observed(&[&https[..60]]).await.as_deref(), Some("tls"));
    for hello in [client_hello(&[]), client_hello(&[b"imap"])] {
        assert_eq!(observed(&[&hello]).await.as_deref(), Some("tls"));
    }
    assert_eq!(observed(&[GET]).await.as_deref(), Some("http"));
    assert_eq!(
        observed(&[&GET[..9], &GET[9..]]).await.as_deref(),
        Some("http")
    );
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert_eq!(observed(&[preface]).await.as_deref(), Some("http"));
    for other in [
        &b"SSH-2.0-OpenSSH_9.9\r\n"[..],
        b"GET /unfinished",
        b"GET lost\r\n",
        b"\x16\x03\x01\x00\x04\x02\x00\x00\x00",
        &[0xff; 9000],
    ] {
        assert_eq!(observed(&[other]).await, None, "{other:?}");
    }
}

#[tokio::test]
async fn observing_a_stream_leaves_its_bytes_alone() {
    let (mut app, inbound) = tokio::io::duplex(64);
    let sent = [client_hello(&[b"h2"]), vec![9; 20_000]].concat();
    let copy = sent.clone();
    let writer = tokio::spawn(async move { app.write_all(&copy).await.unwrap() });
    let mut stream = ObservedStream::new(inbound, &[]);
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    writer.await.unwrap();
    assert_eq!(received, sent);
    assert!(stream.settled());
}

#[test]
fn udp_protocols_are_recognized_by_structure_only() {
    let mut initial = vec![
        0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e,
    ];
    initial.resize(1200, 0xaa);
    assert_eq!(udp_app_protocol(&initial), Some(AppProtocol::Quic));
    assert_eq!(udp_app_protocol(&initial[..1199]), None);
    let mut handshake = initial.clone();
    handshake[0] = 0xe3;
    assert_eq!(udp_app_protocol(&handshake), None);
    let mut unknown_version = initial;
    unknown_version[1] = 0x55;
    assert_eq!(udp_app_protocol(&unknown_version), None);

    let query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    assert_eq!(udp_app_protocol(query), Some(AppProtocol::Dns));
    let mut edns = query.to_vec();
    edns[11] = 1;
    edns.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    assert_eq!(udp_app_protocol(&edns), Some(AppProtocol::Dns));
    let mut answer = query.to_vec();
    answer[2] |= 0x80;
    let mut trailing = query.to_vec();
    trailing.push(0);
    for other in [&answer, &trailing, &query[..20].to_vec(), &vec![0; 40]] {
        assert_eq!(udp_app_protocol(other), None);
    }
}

/// Live rows carry the whole chain under the id history will use, and UDP dials
/// meow lists itself do not show up a second time.
#[tokio::test]
async fn live_rows_keep_every_group_of_the_chain_and_the_history_id() {
    let yaml = "proxy-groups:\n  - {name: Inner, type: select, proxies: [DIRECT]}\n  \
                - {name: Middle, type: select, proxies: [Inner]}\n  \
                - {name: Outer, type: select, proxies: [Middle]}\nrules: ['MATCH,Outer']\n";
    let route = json!(["DIRECT", "Inner", "Middle", "Outer"]);
    let (tunnel, hub) = engine(yaml).await;

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut app, mut inbound) = tokio::io::duplex(4096);
    app.write_all(GET).await.unwrap();
    let tcp = tokio::spawn({
        let (tunnel, dst) = (tunnel.clone(), silent.local_addr().unwrap());
        async move {
            let metadata = metadata(Network::Tcp, dst);
            meow_tunnel::route_inbound_tcp(tunnel.inner(), &mut inbound, metadata, &[]).await;
        }
    });
    let (tx, rx) = mpsc::channel(1);
    let (reply_tx, _reply_rx) = mpsc::channel(1);
    tx.send(b"ping".to_vec()).await.unwrap();
    let udp = tokio::spawn({
        let (tunnel, hub) = (tunnel.clone(), Arc::clone(&hub));
        let key = (
            "198.18.0.1:40000".parse().unwrap(),
            socket.local_addr().unwrap(),
        );
        async move { relay_udp_flow(&tunnel, &hub, rx, reply_tx, key, Arc::default(), None).await }
    });
    let (_peer, _) = silent.accept().await.unwrap();
    socket.recv_from(&mut [0; 8]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let rows = |status: EngineStatusPayload| {
        let mut rows = serde_json::to_value(status.flows).unwrap();
        let rows = rows.as_array_mut().unwrap();
        rows.sort_by_key(|row| row["network"].as_str().unwrap().to_owned());
        rows.clone()
    };
    let live = rows(hub.snapshot_status(&tunnel, false));
    assert_eq!(live.len(), 2, "{live:?}");
    for row in &live {
        assert_eq!(row["status"], "active");
        assert_eq!(row["route"], route);
        assert_eq!(row["detail"]["group"], "Outer");
        assert_eq!(row["detail"]["node"], "DIRECT");
        assert_eq!(row["detail"]["stage"], "relay");
        assert_eq!(row["detail"].get("success"), None);
    }

    drop((app, tx, _peer));
    tcp.await.unwrap();
    let _ = udp.await.unwrap();
    let ended = rows(hub.snapshot_status(&tunnel, false));
    assert_eq!(ended.len(), 2, "{ended:?}");
    for (before, after) in live.iter().zip(&ended) {
        assert_eq!(before["id"], after["id"]);
        assert_ne!(after["endedAt"], 0);
        assert_eq!(after["route"], route);
    }
}

/// A flow through `hops`, innermost group first, keeps its rows but not a partial path.
async fn assert_route_dropped(hops: &[String]) {
    let mut yaml = "proxy-groups:\n".to_owned();
    let mut member = "DIRECT";
    for hop in hops {
        yaml += &format!("  - {{name: '{hop}', type: select, proxies: ['{member}']}}\n");
        member = hop;
    }
    yaml += &format!("rules: ['MATCH,{member}']\n");

    let (tunnel, hub) = engine(&yaml).await;
    relay_tcp(&tunnel, server(b"hello").await, GET, 5).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tx, rx) = mpsc::channel(1);
    let (reply_tx, _reply_rx) = mpsc::channel(1);
    tx.send(b"ping".to_vec()).await.unwrap();
    drop(tx);
    let key = (
        "198.18.0.1:40000".parse().unwrap(),
        socket.local_addr().unwrap(),
    );
    let _ = relay_udp_flow(&tunnel, &hub, rx, reply_tx, key, Arc::default(), None).await;

    let status = serde_json::to_value(hub.snapshot_status(&tunnel, true)).unwrap();
    assert_eq!(status["flows"].as_array().unwrap().len(), 2, "{status}");
    for row in status["flows"].as_array().unwrap() {
        assert_eq!(row.get("route"), None, "{row}");
        assert_eq!(row["detail"]["node"], "DIRECT", "the dialed node is known");
    }
    let samples = status["connections"].as_array().unwrap();
    assert_eq!(samples.len(), 1, "the UDP flow has no hostname to report");
    assert_eq!(samples[0]["route"], json!([]), "{status}");
}

#[tokio::test]
async fn a_chain_that_cannot_be_shown_whole_is_not_shown_at_all() {
    let group = |name: &str| name.to_owned();
    assert_route_dropped(&[group("Inner"), group("203.0.113.9"), group("Outer")]).await;
    assert_route_dropped(&[group("Inner"), "x".repeat(129), group("Outer")]).await;
    let deep: Vec<_> = (0..16).map(|i| format!("G{i}")).collect();
    assert_route_dropped(&deep).await;
    let deeper: Vec<_> = (0..20).map(|i| format!("G{i}")).collect();
    assert_route_dropped(&deeper).await;
}
