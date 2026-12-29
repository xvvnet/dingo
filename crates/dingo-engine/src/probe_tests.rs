//! `engine/probe.rs` inside a real engine, against local listeners.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, UdpSocket};

use crate::EngineCore;
use crate::config::sanitize_dingo_yaml;
use crate::probe::{self, ProbeKind, ProbeOutcome, ProbeRequest, ProbeRow};
use crate::test_util::ENGINE_TEST_LOCK;

const REVISION: u64 = 7;

fn request(kind: ProbeKind, node: Option<&str>) -> ProbeRequest {
    ProbeRequest {
        id: "probe-1".to_owned(),
        revision: REVISION,
        kind,
        node: node.map(str::to_owned),
    }
}

/// `silent` accepts and never answers; `refused` has no listener.
fn yaml(silent: SocketAddr, refused: SocketAddr, rule: &str) -> String {
    format!(
        r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 192.0.2.53
proxies:
  - {{name: silent, type: socks5, server: 127.0.0.1, port: {silent}}}
  - {{name: refused, type: socks5, server: 127.0.0.1, port: {refused}}}
  - {{name: chained, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: front}}
proxy-groups:
  - {{name: front, type: fallback, proxies: [refused, silent], url: "https://probe.example.com/generate_204", interval: 3600, lazy: true}}
  - {{name: pick, type: select, proxies: [front, silent]}}
rules:
  - {rule}
"#,
        silent = silent.port(),
        refused = refused.port(),
    )
}

struct Fixture {
    core: EngineCore,
    accepted: Arc<AtomicUsize>,
    dns: Arc<Mutex<Vec<Vec<u8>>>>,
    dns_answers: Arc<AtomicBool>,
}

impl Fixture {
    async fn new(rule: &str) -> Self {
        crate::test_util::test_home();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused = closed.local_addr().unwrap();
        drop(closed);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = socket.local_addr().unwrap();
        let dns = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&dns);
        let dns_answers = Arc::new(AtomicBool::new(true));
        let answers = Arc::clone(&dns_answers);
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
                let query = buffer[..len].to_vec();
                let mut request = hickory_proto::op::Message::from_vec(&query).unwrap();
                seen.lock().unwrap().push(query);
                if !answers.load(Ordering::SeqCst) {
                    continue;
                }
                let name = request.queries[0].name.clone();
                request.metadata.message_type = hickory_proto::op::MessageType::Response;
                request.add_answer(hickory_proto::rr::Record::from_rdata(
                    name.clone(),
                    60,
                    hickory_proto::rr::RData::NS(hickory_proto::rr::rdata::NS(name)),
                ));
                let _ = socket.send_to(&request.to_vec().unwrap(), peer).await;
            }
        });

        let mut sanitized = sanitize_dingo_yaml(&yaml(silent, refused, rule)).unwrap();
        // The allowlist refuses a loopback DNS server, so the test's own goes in after it.
        sanitized.raw.dns.as_mut().unwrap().nameserver = Some(vec![dns_addr.to_string()]);
        let core = EngineCore::build_and_start(sanitized, false).await.unwrap();
        Self {
            core,
            accepted,
            dns,
            dns_answers,
        }
    }

    fn start(&self, request: ProbeRequest) -> tokio::task::JoinHandle<ProbeOutcome> {
        let handle = self.core.probe_handle().unwrap();
        tokio::task::spawn_blocking(move || handle.run(request, REVISION))
    }

    async fn run(&self, kind: ProbeKind, node: Option<&str>) -> Vec<ProbeRow> {
        let result = self.start(request(kind, node)).await.unwrap().unwrap();
        assert_eq!(result.id, "probe-1");
        result.results
    }

    fn alive(&self, name: &str) -> bool {
        self.core.tunnel.proxy(name).unwrap().alive()
    }

    fn stop(self) {
        self.core.begin_shutdown();
        meow_common::clear_host_resolver();
    }
}

fn reasons(rows: &[ProbeRow]) -> Vec<Option<&str>> {
    rows.iter().map(|row| row.reason.as_deref()).collect()
}

#[test]
fn requests_choose_only_a_kind_and_a_node() {
    let parse = |json: &str| ProbeRequest::parse(json.as_bytes());
    assert!(parse(r#"{"id":"a","revision":1,"kind":"health"}"#).is_ok());
    assert!(parse(r#"{"id":"a-3","revision":1,"kind":"node","node":"x"}"#).is_ok());
    assert!(parse(r#"{"id":"a","revision":1,"kind":"download"}"#).is_ok());
    for bad in [
        r#"{"id":"a","revision":1,"kind":"node"}"#,
        r#"{"id":"a","revision":1,"kind":"all","node":"x"}"#,
        r#"{"id":"a","revision":0,"kind":"health"}"#,
        r#"{"id":"","revision":1,"kind":"health"}"#,
        r#"{"id":"a/b","revision":1,"kind":"health"}"#,
        r#"{"id":"a","revision":1,"kind":"download","node":"x"}"#,
        r#"{"id":"a","revision":1,"kind":"exec"}"#,
        r#"{"id":"a","revision":1,"kind":"dns","url":"https://example.com"}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_exports_only_recorded_measurements() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let engine = Fixture::new("MATCH,pick").await;
    // The engine's own first check may still be running, so set every record here.
    engine.core.tunnel.reconcile_health_checks(&[]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let silent = engine.core.tunnel.proxy("silent").unwrap();
    silent.health().record_delay(42);
    engine
        .core
        .tunnel
        .proxy("refused")
        .unwrap()
        .health()
        .record_delay(0);
    let before = engine.accepted.load(Ordering::SeqCst);

    let rows = engine.run(ProbeKind::Health, None).await;
    let row = |node: &str| {
        rows.iter()
            .find(|row| row.group.is_none() && row.node.as_deref() == Some(node))
            .unwrap()
    };
    assert_eq!(
        (row("silent").ok, row("silent").latency_ms),
        (true, Some(42))
    );
    assert_eq!(row("silent").protocol.as_deref(), Some("socks5"));
    assert_eq!(row("refused").reason.as_deref(), Some("check_failed"));
    assert_eq!(row("chained").reason.as_deref(), Some("not_measured"));
    assert_eq!(row("chained").latency_ms, None);
    let front = rows
        .iter()
        .find(|row| row.group.as_deref() == Some("front"))
        .unwrap();
    assert_eq!(
        (front.node.as_deref(), front.latency_ms),
        (Some("silent"), Some(42))
    );
    assert!(rows.iter().all(|row| row.node.as_deref() != Some("REJECT")));

    silent.health().set_alive(false);
    let rows = engine.run(ProbeKind::Health, None).await;
    let down = rows
        .iter()
        .find(|row| row.group.is_none() && row.node.as_deref() == Some("silent"));
    assert_eq!(down.unwrap().reason.as_deref(), Some("marked_down"));
    assert_eq!(down.unwrap().latency_ms, None);
    assert_eq!(
        engine.accepted.load(Ordering::SeqCst),
        before,
        "health sends nothing"
    );
    engine.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_probes_never_change_node_or_group_state() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let engine = Fixture::new("MATCH,pick").await;
    engine.core.tunnel.reconcile_health_checks(&[]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    for name in ["silent", "refused", "chained"] {
        engine
            .core
            .tunnel
            .proxy(name)
            .unwrap()
            .health()
            .record_delay(9);
    }
    let picked = engine.core.tunnel.proxy("front").unwrap().current();
    assert_eq!(picked.as_deref(), Some("refused"));

    // Through the group, one refused dial would take `refused` down at once.
    assert_eq!(
        reasons(&engine.run(ProbeKind::Node, Some("chained")).await),
        [Some("connection_refused")]
    );
    let current = engine.run(ProbeKind::Current, None).await;
    assert_eq!(reasons(&current), [Some("connection_refused")]);
    assert_eq!(current[0].node.as_deref(), Some("refused"));
    assert_eq!(current[0].group.as_deref(), Some("pick"));
    let download = engine.run(ProbeKind::Download, None).await;
    assert_eq!(reasons(&download), [Some("connection_refused")]);
    assert_eq!((download[0].bytes, download[0].duration_ms), (None, None));

    let all = engine.run(ProbeKind::All, None).await;
    let names: Vec<_> = all.iter().map(|row| row.node.as_deref().unwrap()).collect();
    assert_eq!(names, ["chained", "refused", "silent"]);
    assert_eq!(
        reasons(&all),
        [
            Some("connection_refused"),
            Some("connection_refused"),
            Some("timeout")
        ]
    );
    assert!(all.iter().all(|row| !row.ok && row.latency_ms.is_none()));

    assert_eq!(engine.core.tunnel.proxy("front").unwrap().current(), picked);
    for name in ["silent", "refused", "chained"] {
        assert!(engine.alive(name), "{name}");
        let history = engine.core.tunnel.proxy(name).unwrap().delay_history();
        assert_eq!(history.last().unwrap().delay, 9, "{name}");
    }
    for unknown in ["nope", "front", "REJECT"] {
        let outcome = engine
            .start(request(ProbeKind::Node, Some(unknown)))
            .await
            .unwrap();
        assert_eq!(outcome, Err("unknownNode"), "{unknown}");
    }
    engine.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_probe_runs_at_a_time_and_stopping_the_engine_ends_it() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let engine = Fixture::new("MATCH,silent").await;
    engine.core.tunnel.reconcile_health_checks(&[]);
    let running = engine.start(request(ProbeKind::Node, Some("silent")));
    while engine.accepted.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let second = engine.start(request(ProbeKind::Dns, None)).await.unwrap();
    assert_eq!(second, Err("busy"));

    let stopping = Instant::now();
    engine.core.begin_shutdown();
    assert_eq!(running.await.unwrap(), Err("inactive"));
    assert!(stopping.elapsed() < Duration::from_secs(1));
    engine.stop();
}

#[test]
fn a_runtime_shut_down_under_a_probe_answers_inactive() {
    let _lock = ENGINE_TEST_LOCK.blocking_lock();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let engine = runtime.block_on(Fixture::new("MATCH,silent"));
    let handle = engine.core.probe_handle().unwrap();
    let probe =
        std::thread::spawn(move || handle.run(request(ProbeKind::Node, Some("silent")), REVISION));
    std::thread::sleep(Duration::from_millis(200));
    runtime.shutdown_timeout(Duration::from_secs(3));
    assert_eq!(probe.join().unwrap(), Err("inactive"));
    drop(engine);
    meow_common::clear_host_resolver();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_revision_and_a_rejected_route_are_reported() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let engine = Fixture::new("MATCH,REJECT").await;
    let handle = engine.core.probe_handle().unwrap();
    let stale = tokio::task::spawn_blocking(move || {
        handle.run(request(ProbeKind::Health, None), REVISION + 1)
    });
    assert_eq!(stale.await.unwrap(), Err("revision"));
    assert_eq!(
        reasons(&engine.run(ProbeKind::Current, None).await),
        [Some("rejected")]
    );
    engine.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_asks_the_configured_server_every_time() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let engine = Fixture::new("MATCH,silent").await;
    engine.core.tunnel.reconcile_health_checks(&[]);
    engine.dns.lock().unwrap().clear();
    for _ in 0..2 {
        let rows = engine.run(ProbeKind::Dns, None).await;
        assert!(rows[0].ok, "{rows:?}");
        assert!(rows[0].latency_ms.is_some());
    }
    let asked = engine
        .dns
        .lock()
        .unwrap()
        .iter()
        .filter(|query| {
            hickory_proto::op::Message::from_vec(query)
                .is_ok_and(|query| query.queries[0].name.to_ascii() == "cloudflare.com.")
        })
        .count();
    assert_eq!(asked, 2);

    engine.dns_answers.store(false, Ordering::SeqCst);
    let rows = engine.run(ProbeKind::Dns, None).await;
    assert_eq!(reasons(&rows), [Some("timeout")]);
    engine.stop();
}

#[tokio::test]
async fn a_download_stops_at_the_byte_limit_or_the_time_limit() {
    let limit = probe::MAX_DOWNLOAD_BYTES;
    let mut endless = tokio::io::repeat(0);
    let (bytes, _, reason) = probe::read_body(&mut endless, limit, Duration::from_secs(60)).await;
    assert_eq!((bytes, reason), (limit, None));

    let (mut stalled, _peer) = tokio::io::duplex(64);
    let (bytes, _, reason) = probe::read_body(&mut stalled, limit, Duration::from_millis(50)).await;
    assert_eq!((bytes, reason), (0, Some("time_limit")));
}

/// The real targets, over DIRECT: `cargo test -- --ignored live_targets`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the internet"]
async fn live_targets_answer_within_the_limits() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    crate::test_util::test_home();
    let yaml = "mode: rule\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.0/8\n  nameserver: [1.1.1.1]\nproxies:\n  - {name: out, type: direct}\nrules:\n  - MATCH,out\n";
    let core = EngineCore::build_and_start(sanitize_dingo_yaml(yaml).unwrap(), false)
        .await
        .unwrap();
    for kind in [
        ProbeKind::Node,
        ProbeKind::All,
        ProbeKind::Current,
        ProbeKind::Dns,
        ProbeKind::Download,
    ] {
        let node = (kind == ProbeKind::Node).then_some("out");
        let handle = core.probe_handle().unwrap();
        let result = tokio::task::spawn_blocking(move || handle.run(request(kind, node), REVISION))
            .await
            .unwrap();
        println!("{kind:?}: {}", probe::to_json(&result));
        let result = result.unwrap();
        assert!(result.results[0].ok);
        assert!(result.results[0].bytes.unwrap_or(0) <= probe::MAX_DOWNLOAD_BYTES);
    }
    core.begin_shutdown();
    meow_common::clear_host_resolver();
}

/// The passive health log reads on a thread of its own, at any moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reading_health_neither_takes_nor_waits_for_the_probe_slot() {
    let _lock = ENGINE_TEST_LOCK.lock().await;
    let fixture = Fixture::new("MATCH,pick").await;

    let slow = fixture.start(request(ProbeKind::Node, Some("silent")));
    while fixture.accepted.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let health = fixture.start(request(ProbeKind::Health, None));
    assert!(!health.await.unwrap().unwrap().results.is_empty());
    let second = fixture.start(request(ProbeKind::Node, Some("refused")));
    assert_eq!(
        second.await.unwrap(),
        Err("busy"),
        "active probes stay one at a time"
    );
    assert!(!slow.is_finished(), "both ran while the slot was held");
    probe::cancel();
    assert_eq!(slow.await.unwrap(), Err("inactive"));

    // Reads hammering the engine never turn an active probe away. `unknownNode` is answered
    // from inside the slot, without traffic.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..2)
        .map(|_| {
            let done = Arc::clone(&done);
            let handles: Vec<_> = (0..500)
                .map(|_| fixture.core.probe_handle().unwrap())
                .collect();
            tokio::task::spawn_blocking(move || {
                let mut read = 0;
                for handle in handles {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    handle
                        .run(request(ProbeKind::Health, None), REVISION)
                        .unwrap();
                    read += 1;
                }
                read
            })
        })
        .collect();
    for _ in 0..300 {
        let active = fixture.start(request(ProbeKind::Node, Some("missing")));
        assert_eq!(active.await.unwrap(), Err("unknownNode"));
    }
    done.store(true, Ordering::SeqCst);
    for reader in readers {
        assert!(reader.await.unwrap() > 0);
    }
    fixture.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_names_keep_the_reply_within_the_hosts_buffer() {
    /// The `control_probe` buffer of the iOS host, the smallest there is.
    const BUFFER: usize = 128 * 1024;
    let _lock = ENGINE_TEST_LOCK.lock().await;
    crate::test_util::test_home();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let name = |prefix: &str, index: usize| format!("{}{index:04}", prefix.repeat(124));
    let mut yaml = "mode: rule\nipv6: false\nproxies:\n".to_owned();
    for index in 0..300 {
        yaml += &format!(
            "  - {{name: {}, type: socks5, server: 127.0.0.1, port: {port}}}\n",
            name("节", index)
        );
    }
    yaml += "proxy-groups:\n";
    for index in 0..100 {
        yaml += &format!(
            "  - {{name: {}, type: select, proxies: [{}]}}\n",
            name("组", index),
            name("节", index)
        );
    }
    yaml += "rules:\n  - MATCH,DIRECT\n";
    let sanitized = sanitize_dingo_yaml(&yaml).unwrap();
    let core = EngineCore::build_and_start(sanitized, false).await.unwrap();

    for (kind, total) in [(ProbeKind::Health, 400), (ProbeKind::All, 300)] {
        let mut request = request(kind, None);
        request.id = "a".repeat(64);
        let handle = core.probe_handle().unwrap();
        let outcome = tokio::task::spawn_blocking(move || handle.run(request, REVISION))
            .await
            .unwrap();
        let json = probe::to_json(&outcome);
        let rows = outcome.unwrap().results;
        let all = serde_json::to_vec(&rows).unwrap().len();
        eprintln!(
            "{kind:?}: {} of {total} rows, rows {all} bytes, reply {} bytes",
            rows.len(),
            json.len()
        );
        assert!(json.len() <= BUFFER, "{kind:?}: {} bytes", json.len());
        let (marker, kept) = rows.split_last().unwrap();
        assert_eq!(marker.reason.as_deref(), Some("truncated"));
        assert!(marker.node.is_none() && marker.group.is_none());
        assert!(kept.iter().all(|row| {
            row.reason.as_deref() != Some("truncated")
                && row
                    .node
                    .as_ref()
                    .is_some_and(|node| node.chars().count() == 128)
        }));
        // Only as many rows are left out as have to be.
        assert!(json.len() > BUFFER - 1024, "{kind:?}: {} bytes", json.len());
    }
    core.begin_shutdown();
    meow_common::clear_host_resolver();
}
