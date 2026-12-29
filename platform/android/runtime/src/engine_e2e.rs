//! The real `dingo-server` binary, its WebSocket, `dingo-core`, this crate's tunnel manager and
//! a running shared engine, end to end.
//!
//! Stand-ins: a socketpair for the TUN fd, `VpnService.protect` (Android only), local SOCKS5
//! nodes with a chosen fault, and a TCP relay before the server that can cut the connection.
//! No probe answer, flow row or failure reason is written by hand. The working node only
//! reaches the probe's two fixed public targets.
//!
//! ```sh
//! (cd server && cargo build)
//! cd platform/android/runtime && cargo test engine_e2e -- --ignored --nocapture
//! ```

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;

use dingo_core::api::UreqApiClient;
use dingo_core::config::parse_operator_config;
use dingo_core::service::realtime::RealtimeConfig;
use dingo_core::service::{DingoService, ServicePlatformPolicy};
use dingo_core::storage::{FileSecretStore, FileStateStore};
use dingo_core::types::{ClientRequest, Snapshot};
use dingo_engine::routing::{DINGO_TUN_DNS_V4, DINGO_TUN_IPV4};
use dingo_engine::test_util::{
    ParsedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, build_tcp_packet, build_udp_packet,
    parse_packet,
};
use serde_json::{Value, json};

use super::*;

#[path = "../../../../ext/dingo-native/tests/support/local_server.rs"]
mod local_server;
use local_server::{ChildGuard, find_server_binary, run_server_cli, wait_for_healthz};

const EMAIL: &str = "engine-e2e@example.test";
const LATENCY_TARGET: &str = "www.gstatic.com:443";
const DOWNLOAD_TARGET: &str = "speed.cloudflare.com:443";
const MAX_DOWNLOAD_BYTES: u64 = 5_000_000;
/// The server refuses two probes of one device within three seconds.
const PROBE_INTERVAL: Duration = Duration::from_millis(3_100);

// ---- Local nodes ----

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// Accepts and never answers.
    Silent,
    /// Hangs up before the SOCKS5 greeting is answered.
    HangsUp,
    /// Reports a connected target, then hangs up.
    CutsTarget,
}

/// A SOCKS5 proxy on loopback.
struct Node {
    port: u16,
    dials: Arc<AtomicU64>,
    /// What it was asked to connect to.
    targets: Arc<Mutex<Vec<String>>>,
    downloaded: Arc<AtomicU64>,
}

impl Node {
    fn start(fault: Fault, web: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let node = Self {
            port: listener.local_addr().unwrap().port(),
            dials: Arc::default(),
            targets: Arc::default(),
            downloaded: Arc::default(),
        };
        let (dials, targets, downloaded) = (
            Arc::clone(&node.dials),
            Arc::clone(&node.targets),
            Arc::clone(&node.downloaded),
        );
        thread::spawn(move || {
            let mut held = Vec::new();
            for peer in listener.incoming().flatten() {
                dials.fetch_add(1, Ordering::SeqCst);
                if fault == Fault::Silent {
                    held.push(peer);
                    continue;
                }
                let (targets, downloaded) = (Arc::clone(&targets), Arc::clone(&downloaded));
                thread::spawn(move || serve_socks(peer, fault, web, &targets, &downloaded));
            }
        });
        node
    }

    fn dials(&self) -> u64 {
        self.dials.load(Ordering::SeqCst)
    }
}

fn serve_socks(
    mut peer: TcpStream,
    fault: Fault,
    web: SocketAddr,
    targets: &Mutex<Vec<String>>,
    downloaded: &AtomicU64,
) -> Option<()> {
    let mut head = [0u8; 2];
    peer.read_exact(&mut head).ok()?;
    peer.read_exact(&mut vec![0; usize::from(head[1])]).ok()?;
    if fault == Fault::HangsUp {
        return None;
    }
    peer.write_all(&[5, 0]).ok()?;
    let mut request = [0u8; 4];
    peer.read_exact(&mut request).ok()?;
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            peer.read_exact(&mut ip).ok()?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            peer.read_exact(&mut len).ok()?;
            let mut name = vec![0; usize::from(len[0])];
            peer.read_exact(&mut name).ok()?;
            String::from_utf8(name).ok()?
        }
        _ => return None,
    };
    let mut port = [0u8; 2];
    peer.read_exact(&mut port).ok()?;
    let target = format!("{host}:{}", u16::from_be_bytes(port));
    targets.lock().unwrap().push(target.clone());

    let upstream = match target.as_str() {
        _ if fault == Fault::CutsTarget => None,
        LATENCY_TARGET | DOWNLOAD_TARGET => Some(TcpStream::connect(&target).ok()?),
        _ if host.ends_with(".example.test") => Some(TcpStream::connect(web).ok()?),
        _ => {
            let _ = peer.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
            return None;
        }
    };
    peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).ok()?;
    let upstream = upstream?;
    let (reader, writer) = (upstream.try_clone().ok()?, peer.try_clone().ok()?);
    let up = thread::spawn(move || pump(peer, upstream, None));
    pump(
        reader,
        writer,
        (target == DOWNLOAD_TARGET).then_some(downloaded),
    );
    let _ = up.join();
    Some(())
}

fn pump(mut from: TcpStream, mut to: TcpStream, count: Option<&AtomicU64>) {
    let mut buffer = [0u8; 16 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buffer) {
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
        if let Some(count) = count {
            count.fetch_add(read as u64, Ordering::SeqCst);
        }
    }
    let _ = to.shutdown(Shutdown::Write);
    let _ = from.shutdown(Shutdown::Read);
}

fn web_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut peer in listener.incoming().flatten() {
            let _ = peer.read(&mut [0; 4096]);
            let _ = peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        }
    });
    addr
}

fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Loopback in front of the server; [`Relay::cut`] drops every open connection.
struct Relay {
    port: u16,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Relay {
    fn start(server: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let kept = Arc::clone(&open);
        thread::spawn(move || {
            for peer in listener.incoming().flatten() {
                let Ok(upstream) = TcpStream::connect(&server) else {
                    continue;
                };
                kept.lock()
                    .unwrap()
                    .extend([peer.try_clone().unwrap(), upstream.try_clone().unwrap()]);
                let (from, to) = (upstream.try_clone().unwrap(), peer.try_clone().unwrap());
                thread::spawn(move || pump(peer, upstream, None));
                thread::spawn(move || pump(from, to, None));
            }
        });
        Self { port, open }
    }

    fn cut(&self) {
        for stream in self.open.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

// ---- The device ----

/// Starts the engine that `RealAndroidEngineFactory` starts, off Android.
struct HostEngineFactory;

impl TunnelEngineFactory for HostEngineFactory {
    type Engine = RealAndroidEngine;

    fn inspect_ipv6(&self, yaml: &str) -> Result<bool, String> {
        RealAndroidEngineFactory.inspect_ipv6(yaml)
    }

    fn start(
        &self,
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: Arc<dyn Fn(i32) -> bool + Send + Sync>,
    ) -> Result<Self::Engine, String> {
        dingo_engine::AndroidEngine::start_on_test_host(yaml, tun, home, protect)
            .map(RealAndroidEngine)
    }
}

#[derive(Default)]
struct SocketpairHost {
    tun: Mutex<Option<UnixDatagram>>,
}

impl VpnHostOps for SocketpairHost {
    fn establish(&self, _ipv6: bool) -> Result<OwnedFd, String> {
        let (engine, app) = UnixDatagram::pair().map_err(|e| e.to_string())?;
        *self.tun.lock().unwrap() = Some(app);
        Ok(engine.into())
    }

    fn protect(&self, _fd: i32) -> bool {
        true
    }

    fn stop(&self) {
        *self.tun.lock().unwrap() = None;
    }
}

type Manager = AndroidTunnelManager<HostEngineFactory, SocketpairHost, SystemClock>;

struct Device {
    id: String,
    host: Arc<SocketpairHost>,
    manager: Arc<Manager>,
    service: Arc<DingoService>,
}

/// Also after a failed assertion, so the next test can start its engine.
impl Drop for Device {
    fn drop(&mut self) {
        self.manager.request(&HostRequest::disconnect());
    }
}

impl Device {
    fn request(&self, request: ClientRequest) -> Snapshot {
        let snapshot = self.service.handle_request(request);
        assert!(snapshot.error.is_none(), "{:?}", snapshot.error);
        snapshot
    }

    /// One HTTP request by an app on the device: packets in and out of the TUN.
    fn browse(&self, domain: &str, port: u16) -> Vec<u8> {
        let guard = self.host.tun.lock().unwrap();
        let tun = guard.as_ref().unwrap();
        tun.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let app = |port| SocketAddr::from((DINGO_TUN_IPV4.addr(), port));
        // The next packet for `port`, or `None` after the read timeout.
        let recv = |port: u16| -> Option<ParsedPacket> {
            let mut buffer = [0u8; 2048];
            loop {
                let read = tun.recv(&mut buffer).ok()?;
                match parse_packet(&buffer[..read]) {
                    Some(packet) if packet.dst == app(port) => return Some(packet),
                    _ => {}
                }
            }
        };

        let mut query = vec![0x44, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in domain.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let dns = SocketAddr::from((DINGO_TUN_DNS_V4, 53));
        tun.send(&build_udp_packet(app(port), dns, &query)).unwrap();
        let answer = recv(port).expect("DNS answer").payload;
        let ip: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
        assert_eq!(ip[0], 28, "a Fake-IP address");

        let (src, dst) = (app(port), SocketAddr::from((ip, 80)));
        let send = |seq, ack, flags, data: &[u8]| {
            tun.send(&build_tcp_packet(src, dst, seq, ack, flags, data))
                .unwrap();
        };
        send(1000, 0, TCP_SYN, b"");
        let mut ack = loop {
            let packet = recv(port).expect("SYN-ACK");
            if packet.flags & TCP_SYN != 0 {
                break packet.seq.wrapping_add(1);
            }
        };
        let get = format!("GET / HTTP/1.1\r\nHost: {domain}\r\n\r\n");
        let seq = 1001 + get.len() as u32;
        send(1001, ack, TCP_ACK, b"");
        send(1001, ack, TCP_PSH | TCP_ACK, get.as_bytes());
        let mut reply = Vec::new();
        while let Some(packet) = recv(port) {
            if packet.flags & TCP_RST != 0 {
                return reply;
            }
            if packet.seq == ack {
                ack = ack.wrapping_add(packet.payload.len() as u32);
                reply.extend_from_slice(&packet.payload);
            }
            if packet.flags & TCP_FIN != 0 {
                ack = ack.wrapping_add(1);
            }
            if packet.flags & TCP_FIN != 0 || reply.ends_with(b"hello") {
                break;
            }
            send(seq, ack, TCP_ACK, b"");
        }
        send(seq, ack, TCP_FIN | TCP_ACK, b"");
        reply
    }
}

// ---- The server and its admin ----

#[derive(Clone)]
struct Admin {
    api_url: String,
    token: String,
}

impl Admin {
    fn http(&self, path: &str, body: Option<Value>) -> (u16, Value) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let url = format!("{}{path}", self.api_url);
        let auth = format!("Bearer {}", self.token);
        let mut response = match body {
            Some(body) => agent
                .post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(body.to_string()),
            None => agent.get(&url).header("Authorization", &auth).call(),
        }
        .unwrap();
        let text = response.body_mut().read_to_string().unwrap();
        (
            response.status().as_u16(),
            serde_json::from_str(&text).unwrap(),
        )
    }
}

struct World {
    admin: Admin,
    config_key: String,
    password: String,
    server_dir: PathBuf,
    client_dir: PathBuf,
    relay: Relay,
    _server: ChildGuard,
}

/// An admin request that is still waiting.
struct Pending(thread::JoinHandle<(u16, Value)>);

impl Pending {
    fn running(&self) -> bool {
        !self.0.is_finished()
    }

    fn answer(self) -> (u16, Value) {
        self.0.join().unwrap()
    }

    fn assert_code(self, status: u16, code: &str) {
        let (got, body) = self.answer();
        println!("  -> {got} {body}");
        assert_eq!((got, body["code"].as_str()), (status, Some(code)), "{body}");
    }
}

fn unix_ms() -> u64 {
    SystemClock.now_ms()
}

fn eventually<T>(what: &str, limit: Duration, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

impl World {
    fn start(yaml: &str) -> Self {
        let bin = find_server_binary();
        assert!(bin.is_file(), "build server/ or set DINGO_SERVER_BIN");
        let root = std::env::temp_dir().join(format!("dingo-engine-e2e-{}", uuid::Uuid::new_v4()));
        let (server_dir, client_dir) = (root.join("server"), root.join("client"));
        std::fs::create_dir_all(&server_dir).unwrap();
        std::fs::create_dir_all(&client_dir).unwrap();
        let password = format!("pw-{}", uuid::Uuid::new_v4());
        let admin_token = format!("adm-{}", uuid::Uuid::new_v4());
        run_server_cli(&bin, &server_dir, &["init"], None);
        let config_key = run_server_cli(&bin, &server_dir, &["key", "show"], None);
        run_server_cli(
            &bin,
            &server_dir,
            &["user", "create", "--email", EMAIL, "--password-stdin"],
            Some(&format!("{password}\n")),
        );
        let bind = format!("127.0.0.1:{}", closed_port());
        let child = Command::new(&bin)
            .arg("--data-dir")
            .arg(&server_dir)
            .args(["serve", "--bind", &bind])
            .env("DINGO_ADMIN_TOKEN", &admin_token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let world = Self {
            _server: ChildGuard {
                child,
                cleanup_dir: root,
            },
            admin: Admin {
                api_url: format!("http://{bind}"),
                token: admin_token,
            },
            relay: Relay::start(bind.clone()),
            config_key,
            password,
            server_dir,
            client_dir,
        };
        wait_for_healthz(&bind, Duration::from_secs(10));
        world.publish(yaml);
        world
    }

    fn publish(&self, yaml: &str) {
        run_server_cli(
            &find_server_binary(),
            &self.server_dir,
            &["profile", "set", "--email", EMAIL, "--stdin"],
            Some(yaml),
        );
    }

    /// A signed-in device, wired as `lib.rs` wires the `:vpn` process.
    fn device(&self, name: &str) -> Device {
        let dir = self.client_dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let host = Arc::new(SocketpairHost::default());
        let manager = AndroidTunnelManager::new(
            HostEngineFactory,
            Arc::clone(&host),
            SystemClock,
            engine_home().to_owned(),
        );
        manager.start_watchdog();
        let service = Arc::new(DingoService::new_with_options(
            parse_operator_config(
                Some(&format!("http://127.0.0.1:{}", self.relay.port)),
                Some(&self.config_key),
            ),
            Arc::new(UreqApiClient::new()),
            Arc::clone(&manager) as Arc<dyn HostBridge>,
            Arc::new(FileStateStore::new(dir.clone())),
            Arc::new(FileSecretStore::new(dir.clone())),
            Arc::new(dingo_core::service::SystemClock),
            ServicePlatformPolicy::android(),
            None,
        ));
        service.start_realtime_with_config(RealtimeConfig {
            heartbeat_interval: Duration::from_millis(500),
            backoff_initial: Duration::from_millis(200),
            ..RealtimeConfig::default()
        });
        let before = self.device_ids();
        self.login(&service);
        let id = eventually("the device session", Duration::from_secs(5), || {
            self.device_ids()
                .into_iter()
                .find(|id| !before.contains(id))
        });
        Device {
            id,
            host,
            manager,
            service,
        }
    }

    fn login(&self, service: &DingoService) {
        let snapshot = service.handle_request(ClientRequest::Login {
            email: EMAIL.to_owned(),
            password: self.password.clone(),
        });
        assert!(snapshot.error.is_none(), "{:?}", snapshot.error);
    }

    fn live(&self) -> Vec<Value> {
        let (_, live) = self.admin.http("/admin/api/live", None);
        live["devices"].as_array().cloned().unwrap_or_default()
    }

    fn device_ids(&self) -> Vec<String> {
        self.live()
            .iter()
            .map(|device| device["deviceId"].as_str().unwrap().to_owned())
            .collect()
    }

    fn live_device(&self, device: &Device) -> Value {
        self.live()
            .into_iter()
            .find(|live| live["deviceId"] == device.id.as_str())
            .unwrap_or_default()
    }

    fn wait_state(&self, device: &Device, state: &str, revision: u64) {
        eventually(state, Duration::from_secs(10), || {
            let live = self.live_device(device);
            (live["online"] == true && live["state"] == state && live["revision"] == revision)
                .then_some(())
        });
    }

    fn probe_now(&self, device: &Device, kind: &str, node: Option<&str>) -> Pending {
        let mut body = json!({"email": EMAIL, "deviceId": device.id, "kind": kind});
        if let Some(node) = node {
            body["node"] = json!(node);
        }
        println!("probe {kind} {}", node.unwrap_or_default());
        let admin = self.admin.clone();
        Pending(thread::spawn(move || {
            admin.http("/admin/api/diagnostics", Some(body))
        }))
    }

    /// [`Self::probe_now`] once the server's rate limit allows it.
    fn probe(&self, device: &Device, kind: &str, node: Option<&str>) -> Pending {
        thread::sleep(PROBE_INTERVAL);
        self.probe_now(device, kind, node)
    }

    fn rows(&self, device: &Device, kind: &str, node: Option<&str>) -> Vec<Value> {
        let started = unix_ms();
        let (status, body) = self.probe(device, kind, node).answer();
        println!("  -> {status} {body}");
        assert_eq!(status, 200, "{body}");
        let rows = body["results"].as_array().unwrap().clone();
        assert!(!rows.is_empty());
        if kind != "health" {
            assert!(
                rows.iter()
                    .all(|row| row["checkedAt"].as_u64().unwrap() >= started)
            );
        }
        rows
    }

    /// Uploaded and derived log entries of `device` with this code.
    fn logs(&self, device: &Device, code: &str) -> Vec<Value> {
        let path = format!("/admin/api/logs?limit=500&deviceId={}", device.id);
        let (status, body) = self.admin.http(&path, None);
        assert_eq!(status, 200, "{body}");
        let logs = body["logs"].as_array().unwrap();
        logs.iter()
            .filter(|log| log["code"] == code)
            .cloned()
            .collect()
    }

    /// The stored `/v1/diagnostics` sample of `domain`, uploading what the engine has.
    fn sample(&self, device: &Device, domain: &str) -> (Value, Value) {
        let path = format!("/admin/api/connections?domain={domain}");
        eventually(domain, Duration::from_secs(8), || {
            let local = device.request(ClientRequest::Status);
            let row = local.flows.iter().find(|row| row.domain == domain)?.clone();
            let (_, stored) = self.admin.http(&path, None);
            let stored = stored["connections"].as_array()?.first()?.clone();
            Some((serde_json::to_value(row).unwrap(), stored))
        })
    }
}

/// `set_home_dir` is first-write-wins, so both tests share one directory.
fn engine_home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let name = format!("dingo-engine-e2e-home-{}", uuid::Uuid::new_v4());
        std::env::temp_dir().join(name)
    })
}

/// One engine runs per process.
static ENGINE: Mutex<()> = Mutex::new(());

struct Nodes {
    good: Node,
    silent: Node,
    hangs_up: Node,
    cuts_target: Node,
    refused: u16,
}

impl Nodes {
    fn start() -> Self {
        let web = web_server();
        Self {
            good: Node::start(Fault::None, web),
            silent: Node::start(Fault::Silent, web),
            hangs_up: Node::start(Fault::HangsUp, web),
            cuts_target: Node::start(Fault::CutsTarget, web),
            refused: closed_port(),
        }
    }

    fn yaml(&self, dns: &str) -> String {
        let node = |name: &str, port: u16| {
            format!("  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port}}}\n")
        };
        let nodes = [
            node("good", self.good.port),
            node("silent", self.silent.port),
            node("hangs-up", self.hangs_up.port),
            node("cuts-target", self.cuts_target.port),
            node("refused", self.refused),
        ]
        .concat();
        format!(
            "mode: rule\nipv6: false\n\
             dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.0/8\n  \
             nameserver: [\"{dns}\"]\n\
             proxies:\n{nodes}\
             proxy-groups:\n  \
             - {{name: auto, type: fallback, proxies: [refused, good], \
             url: \"https://www.gstatic.com/generate_204\", interval: 300, lazy: false}}\n  \
             - {{name: pick, type: select, proxies: [auto, good]}}\n\
             rules:\n  - DOMAIN,down.example.test,refused\n  - DOMAIN,cut.example.test,hangs-up\n  \
             - MATCH,pick\n"
        )
    }
}

fn reasons(rows: &[Value]) -> Vec<(&str, Option<&str>)> {
    rows.iter()
        .map(|row| (row["node"].as_str().unwrap(), row["reason"].as_str()))
        .collect()
}

#[test]
#[ignore = "needs a built dingo-server and the probe's two public targets"]
fn engine_e2e_probes_and_flows_report_what_the_engine_measured() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let nodes = Nodes::start();
    let world = World::start(&nodes.yaml("1.1.1.1"));
    let device = world.device("a");
    let idle = world.device("b");
    device.request(ClientRequest::Connect);
    world.wait_state(&device, "connected", 1);
    world.wait_state(&idle, "disconnected", 1);

    // Health: only what the engine's own checks of `auto` found, for this device alone.
    let health = eventually("the engine's health check", Duration::from_secs(25), || {
        let rows = world.rows(&device, "health", None);
        rows.iter()
            .any(|row| row["node"] == "good" && row["ok"] == true)
            .then_some(rows)
    });
    let row = |node: &str| {
        let mut rows = health.iter();
        rows.find(|row| row["node"] == node && row.get("group").is_none())
            .unwrap()
    };
    assert!(row("good")["latencyMs"].as_u64().unwrap() > 0);
    assert_eq!(row("refused")["reason"], "check_failed");
    assert_eq!(row("silent")["reason"], "not_measured");
    let auto = health.iter().find(|row| row["group"] == "auto").unwrap();
    assert_eq!((&auto["node"], &auto["ok"]), (&json!("good"), &json!(true)));
    world
        .probe(&idle, "health", None)
        .assert_code(409, "tunnel_inactive");

    // One node at a time: each fault is named, and only its node is dialled.
    let quiet = nodes.silent.dials();
    let good = &world.rows(&device, "node", Some("good"))[0];
    assert_eq!(
        (&good["ok"], &good["protocol"]),
        (&json!(true), &json!("socks5"))
    );
    assert!(good["latencyMs"].as_u64().unwrap() > 0);
    let faults = [
        ("refused", "connection_refused"),
        ("hangs-up", "connection_closed"),
        ("cuts-target", "tls_failed"),
    ];
    for (node, reason) in faults {
        let rows = world.rows(&device, "node", Some(node));
        assert_eq!(reasons(&rows), [(node, Some(reason))]);
        assert_eq!(
            (&rows[0]["ok"], rows[0].get("latencyMs")),
            (&json!(false), None)
        );
    }
    assert_eq!(nodes.silent.dials(), quiet);

    let all = world.rows(&device, "all", None);
    assert_eq!(
        reasons(&all),
        [
            ("cuts-target", Some("tls_failed")),
            ("good", None),
            ("hangs-up", Some("connection_closed")),
            ("refused", Some("connection_refused")),
            ("silent", Some("timeout")),
        ]
    );
    assert_eq!(nodes.silent.dials(), quiet + 1);

    assert_eq!(world.rows(&device, "dns", None)[0]["ok"], true);
    let current = &world.rows(&device, "current", None)[0];
    assert_eq!(
        (&current["ok"], &current["group"], &current["node"]),
        (&json!(true), &json!("pick"), &json!("good"))
    );

    // Only a kind and a configured node can be chosen, and a download is bounded and rare.
    world
        .probe(&device, "node", Some("elsewhere"))
        .assert_code(400, "unknown_node");
    world
        .probe_now(&device, "download", Some("good"))
        .assert_code(400, "invalid_request");
    let download = &world.rows(&device, "download", None)[0];
    assert_eq!(
        (&download["ok"], &download["node"]),
        (&json!(true), &json!("good"))
    );
    let bytes = download["bytes"].as_u64().unwrap();
    assert!(bytes > 0 && bytes <= MAX_DOWNLOAD_BYTES, "{bytes}");
    assert!(download["durationMs"].as_u64().unwrap() > 0);
    let relayed = nodes.good.downloaded.load(Ordering::SeqCst);
    assert!(
        relayed >= bytes && relayed < MAX_DOWNLOAD_BYTES + MAX_DOWNLOAD_BYTES / 20,
        "{relayed} bytes passed the node for {bytes} reported"
    );
    world
        .probe(&device, "download", None)
        .assert_code(429, "rate_limited");
    let targets = nodes.good.targets.lock().unwrap().clone();
    assert!(targets.contains(&DOWNLOAD_TARGET.to_owned()));
    assert!(
        targets
            .iter()
            .all(|target| [LATENCY_TARGET, DOWNLOAD_TARGET].contains(&target.as_str())),
        "{targets:?}"
    );

    // Failed probes left the engine's own records alone.
    let after = world.rows(&device, "health", None);
    assert!(reasons(&after).contains(&("silent", Some("not_measured"))));
    assert!(reasons(&after).contains(&("good", None)));

    // Flows: the detail the engine wrote is the one the server stores and lists.
    assert!(device.browse("ok.example.test", 41001).ends_with(b"hello"));
    assert!(device.browse("down.example.test", 41002).is_empty());
    assert!(device.browse("cut.example.test", 41003).is_empty());
    let (local, stored) = world.sample(&device, "ok.example.test");
    println!("sample {stored}");
    assert_eq!(stored["detail"], local["detail"]);
    assert_eq!(
        (&stored["id"], &stored["status"]),
        (&local["id"], &json!("success"))
    );
    assert_eq!(
        stored["detail"],
        json!({
            "success": true, "stage": "relay", "port": 80, "appProtocol": "http",
            "proxyProtocol": "socks5", "routeState": "confirmed", "group": "pick", "node": "good",
        })
    );
    for (domain, node, stage, reason) in [
        ("down.example.test", "refused", "dial", "connectionRefused"),
        (
            "cut.example.test",
            "hangs-up",
            "handshake",
            "connectionClosed",
        ),
    ] {
        let (local, stored) = world.sample(&device, domain);
        println!("sample {stored}");
        assert_eq!(stored["detail"], local["detail"]);
        assert_eq!(
            (&stored["id"], &stored["status"]),
            (&local["id"], &json!("failed"))
        );
        let detail = &stored["detail"];
        assert_eq!(
            (
                &detail["node"],
                &detail["stage"],
                &detail["reason"],
                &detail["success"]
            ),
            (&json!(node), &json!(stage), &json!(reason), &json!(false))
        );
        // The admin's reason filter knows the word and finds this connection.
        let path = format!("/admin/api/connections?reason={reason}");
        let (status, found) = world.admin.http(&path, None);
        assert_eq!(status, 200, "{found}");
        let found = found["connections"].as_array().unwrap();
        assert!(
            found.iter().any(|row| row["id"] == stored["id"]),
            "{found:?}"
        );
        // The server derives the log entry from that sample.
        let logs = world.logs(&device, "flow_failed");
        let log = logs.iter().find(|log| log["connectionId"] == stored["id"]);
        let log = log.unwrap_or_else(|| panic!("no log for {domain}: {logs:?}"));
        println!("log {log}");
        assert_eq!(
            (&log["stage"], &log["reason"], &log["configRevision"]),
            (&json!(stage), &json!(reason), &json!(1))
        );
    }
    assert!(world.logs(&idle, "flow_failed").is_empty());
    device.request(ClientRequest::Disconnect);
}

#[test]
#[ignore = "needs a built dingo-server and the probe's two public targets"]
fn engine_e2e_probes_never_outlive_their_tunnel_session_or_connection() {
    let _engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    let nodes = Nodes::start();
    let world = World::start(&nodes.yaml("1.1.1.1"));
    let device = world.device("a");
    device.request(ClientRequest::Connect);
    world.wait_state(&device, "connected", 1);
    // A probe of `silent` holds the engine for about four seconds.
    let hang = || {
        let dials = nodes.silent.dials();
        let pending = world.probe(&device, "node", Some("silent"));
        eventually("the engine to dial", Duration::from_secs(3), || {
            (nodes.silent.dials() > dials).then_some(())
        });
        pending
    };
    let works = || assert_eq!(world.rows(&device, "node", Some("good"))[0]["ok"], true);

    // While the tunnel stays up, nothing tells the engine that the answer is no longer wanted:
    // the device stays busy until the orphaned probe reaches its own limit.
    let recovers = || {
        eventually("the orphaned probe to end", Duration::from_secs(15), || {
            let (status, body) = world.probe(&device, "node", Some("good")).answer();
            println!("  -> {status} {body}");
            assert!(status == 200 || body["code"] == "probe_busy", "{body}");
            (status == 200).then_some(())
        });
    };

    // Heartbeats, uploaded logs, a configuration sync and user traffic all pass meanwhile.
    let debug = json!({"email": EMAIL, "deviceId": device.id, "enabled": true});
    let (status, debug) = world.admin.http("/admin/api/logs/debug", Some(debug));
    assert_eq!((status, &debug["delivered"]), (200, &json!(true)));
    let pending = hang();
    let seen = || world.live_device(&device)["lastSeenAt"].as_u64().unwrap();
    let first = seen();
    world
        .probe_now(&device, "dns", None)
        .assert_code(409, "probe_busy");
    device.request(ClientRequest::Sync);
    assert!(device.browse("ok.example.test", 42001).ends_with(b"hello"));
    assert!(device.browse("down.example.test", 42002).is_empty());
    world.sample(&device, "down.example.test");
    eventually("logs during the probe", Duration::from_secs(3), || {
        let sent = !world.logs(&device, "applied").is_empty();
        (sent && !world.logs(&device, "flow_failed").is_empty()).then_some(())
    });
    eventually(
        "heartbeats during the probe",
        Duration::from_secs(3),
        || (seen() >= first + 900).then_some(()),
    );
    assert!(pending.running(), "the probe must still be waiting");
    let (status, body) = pending.answer();
    assert_eq!(
        (status, &body["results"][0]["reason"]),
        (200, &json!("timeout")),
        "{body}"
    );

    println!("== the user disconnects");
    let pending = hang();
    let stopping = Instant::now();
    device.request(ClientRequest::Disconnect);
    pending.assert_code(409, "tunnel_inactive");
    assert!(stopping.elapsed() < Duration::from_secs(3));
    device.request(ClientRequest::Connect);
    world.wait_state(&device, "connected", 1);
    works();

    println!("== the system revokes the VPN");
    let pending = hang();
    device.manager.handle_os_revoke(|| true);
    pending.assert_code(409, "tunnel_inactive");
    device.service.handle_request(ClientRequest::Status);
    world.wait_state(&device, "disconnected", 1);
    device.request(ClientRequest::Connect);
    world.wait_state(&device, "connected", 1);
    works();

    println!("== the connection to the server drops");
    let pending = hang();
    world.relay.cut();
    pending.assert_code(409, "session_changed");
    eventually(
        "the logged connection loss",
        Duration::from_secs(10),
        || (!world.logs(&device, "control_connection_lost").is_empty()).then_some(()),
    );
    world.wait_state(&device, "connected", 1);
    recovers();

    println!("== a new configuration is published, with a DNS server that never answers");
    let pending = hang();
    // Not port 53, which some networks answer for any address.
    world.publish(&nodes.yaml("192.0.2.53:5353"));
    pending.assert_code(409, "revision_mismatch");
    world.wait_state(&device, "connected", 2);
    let dns = world.rows(&device, "dns", None);
    assert_eq!(
        (&dns[0]["ok"], &dns[0]["reason"]),
        (&json!(false), &json!("timeout"))
    );
    works();

    println!("== the same device signs in again");
    let pending = hang();
    world.login(&device.service);
    pending.assert_code(409, "session_changed");
    device.request(ClientRequest::Connect);
    world.wait_state(&device, "connected", 2);
    recovers();

    println!("== the user signs out");
    let pending = hang();
    device.service.handle_request(ClientRequest::Logout);
    pending.assert_code(409, "session_changed");
    world
        .probe(&device, "health", None)
        .assert_code(404, "device_not_found");
}
