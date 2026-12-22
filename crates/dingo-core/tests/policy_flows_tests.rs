//! Targeted regression tests for `ServicePlatformPolicy` separating local flow visibility
//! (`allow_local_flows`) from remote per-connection diagnostics (`allow_remote_diagnostics`)
//! and `/v1/events` WebSocket `watch` streaming (`allow_live_watch_flows`) across desktop,
//! iOS foreground app, and iOS Tunnel Extension policies.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dingo_core::api::{ApiError, ControlApi};
use dingo_core::config::{OperatorConfig, OperatorConfigState, build_signing_message};
use dingo_core::host::HostBridge;
use dingo_core::service::realtime::RealtimeConfig;
use dingo_core::service::{Clock, DingoService, ServicePlatformPolicy};
use dingo_core::storage::{
    MemorySecretStore, MemoryStateStore, PersistedState, SecretStore, StateStore,
};
use dingo_core::types::{
    ClientRequest, ConfigApiResponse, DiagnosticConnection, FlowRow, HostAction, HostRequest,
    HostResponse,
    LoginApiResponse, TrafficReport, TunnelState,
};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

struct FakeClock {
    now_ms: AtomicU64,
}

impl FakeClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct TestSigner {
    signing_key: SigningKey,
}

impl TestSigner {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    fn public_key_bytes(&self) -> [u8; 32] {
        *self.signing_key.verifying_key().as_bytes()
    }

    fn sign_config(
        &self,
        device_id: &str,
        revision: u64,
        expires_at: u64,
        yaml: &str,
    ) -> ConfigApiResponse {
        let msg = build_signing_message(device_id, revision, expires_at, yaml);
        let sig = self.signing_key.sign(msg.as_bytes());
        ConfigApiResponse {
            revision,
            expires_at: expires_at as i64,
            device_id: device_id.to_owned(),
            yaml: yaml.to_owned(),
            signature: STANDARD.encode(sig.to_bytes()),
        }
    }
}

struct FakeHostBridge {
    state: Mutex<HostResponse>,
    seen_requests: Mutex<Vec<HostRequest>>,
    status_calls: AtomicUsize,
}

impl FakeHostBridge {
    fn new() -> Self {
        Self {
            state: Mutex::new(HostResponse::default()),
            seen_requests: Mutex::new(Vec::new()),
            status_calls: AtomicUsize::new(0),
        }
    }

    fn set_flows(&self, active_tcp: u64, flows: Vec<FlowRow>, partial: bool) {
        let mut st = self.state.lock().unwrap();
        st.active_tcp = active_tcp;
        st.flows = flows;
        st.partial = partial;
    }

    fn set_counters(&self, uploaded: u64, downloaded: u64) {
        let mut st = self.state.lock().unwrap();
        st.uploaded = uploaded;
        st.downloaded = downloaded;
    }

    fn enqueue_diagnostics(&self, samples: Vec<DiagnosticConnection>) {
        let mut st = self.state.lock().unwrap();
        st.connections.extend(samples);
    }

    fn seen_requests(&self) -> Vec<HostRequest> {
        self.seen_requests.lock().unwrap().clone()
    }

    fn status_call_count(&self) -> usize {
        self.status_calls.load(Ordering::SeqCst)
    }
}

impl HostBridge for FakeHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.seen_requests.lock().unwrap().push(req.clone());
        let mut st = self.state.lock().unwrap();
        match req.action {
            HostAction::Connect => {
                st.state = TunnelState::Connected;
                st.connected_at = Some(1_700_000_000_000);
                st.revision = req.revision.unwrap_or(0);
                st.error = None;
            }
            HostAction::Reload => {
                if st.state == TunnelState::Connected {
                    st.revision = req.revision.unwrap_or(st.revision);
                    st.error = None;
                }
            }
            HostAction::Disconnect => {
                st.state = TunnelState::Disconnected;
                st.connected_at = None;
                st.uploaded = 0;
                st.downloaded = 0;
                st.revision = 0;
                st.error = None;
                st.active_tcp = 0;
                st.flows.clear();
                st.partial = false;
            }
            HostAction::Traffic => return HostResponse::default(),
            HostAction::Status => {
                self.status_calls.fetch_add(1, Ordering::SeqCst);
                let mut out = st.clone();
                if req.diagnostics == Some(true) {
                    out.connections = std::mem::take(&mut st.connections);
                } else {
                    st.connections.clear();
                    out.connections.clear();
                }
                return out;
            }
        }
        st.clone()
    }
}

struct MockControlApi {
    signer: TestSigner,
    clock: Arc<FakeClock>,
    valid_token: Mutex<Option<String>>,
    last_device_id: Mutex<Option<String>>,
    diagnostics: Mutex<Vec<Vec<DiagnosticConnection>>>,
}

impl MockControlApi {
    fn new(signer: TestSigner, clock: Arc<FakeClock>) -> Self {
        Self {
            signer,
            clock,
            valid_token: Mutex::new(None),
            last_device_id: Mutex::new(None),
            diagnostics: Mutex::new(Vec::new()),
        }
    }

    fn received_diagnostics(&self) -> Vec<Vec<DiagnosticConnection>> {
        self.diagnostics.lock().unwrap().clone()
    }

    fn verify_token(&self, token: &str) -> Result<(), ApiError> {
        if self.valid_token.lock().unwrap().as_deref() == Some(token) {
            Ok(())
        } else {
            Err(ApiError::Unauthorized("unauthorized".to_owned()))
        }
    }
}

impl ControlApi for MockControlApi {
    fn login(
        &self,
        _api_url: &str,
        email: &str,
        password: &str,
        device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        if password != "pw" {
            return Err(ApiError::Unauthorized("invalid credentials".to_owned()));
        }
        let token = format!("tok-{email}");
        *self.valid_token.lock().unwrap() = Some(token.clone());
        *self.last_device_id.lock().unwrap() = Some(device_id.to_owned());
        Ok(LoginApiResponse {
            token,
            account: email.to_owned(),
        })
    }

    fn get_config(&self, _api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError> {
        self.verify_token(token)?;
        let dev = self
            .last_device_id
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "dev-test".to_owned());
        Ok(self.signer.sign_config(
            &dev,
            1,
            self.clock.now_secs() + 3600,
            "mode: rule\nproxies: []\n",
        ))
    }

    fn post_report(
        &self,
        _api_url: &str,
        token: &str,
        _report: &TrafficReport,
    ) -> Result<(), ApiError> {
        self.verify_token(token)
    }

    fn post_diagnostics(
        &self,
        _api_url: &str,
        token: &str,
        connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        self.verify_token(token)?;
        self.diagnostics.lock().unwrap().push(connections.to_vec());
        Ok(())
    }

    fn logout(&self, _api_url: &str, _token: &str) -> Result<(), ApiError> {
        *self.valid_token.lock().unwrap() = None;
        Ok(())
    }
}

fn sample_flow(id: &str, domain: &str, status: &str, network: &str) -> FlowRow {
    FlowRow {
        id: id.to_owned(),
        started_at: 1_700_000_000_100,
        ended_at: if status == "active" {
            0
        } else {
            1_700_000_000_500
        },
        domain: domain.to_owned(),
        rule: "DOMAIN-SUFFIX,example.com".to_owned(),
        policy: "Proxy".to_owned(),
        outbound: "Tokyo".to_owned(),
        uploaded: 1024,
        downloaded: 4096,
        count: 1,
        network: Some(network.to_owned()),
        status: Some(status.to_owned()),
        latency_ms: Some(42),
    }
}

fn sample_diag() -> DiagnosticConnection {
    DiagnosticConnection {
        id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
        started_at: 1_700_000_000_100,
        ended_at: 1_700_000_000_500,
        domain: "example.com".to_owned(),
        uploaded: 512,
        downloaded: 2048,
        route: vec!["Proxy".to_owned(), "Tokyo".to_owned()],
        rule: Some("DOMAIN-SUFFIX,example.com".to_owned()),
        policy: Some("Proxy".to_owned()),
        outbound: Some("Tokyo".to_owned()),
        network: Some("tcp".to_owned()),
        status: Some("closed".to_owned()),
        latency_ms: Some(42),
    }
}

struct WsConnHandle {
    cmd_tx: mpsc::UnboundedSender<String>,
    text_frames: Arc<Mutex<Vec<Value>>>,
}

impl WsConnHandle {
    fn send_json(&self, val: &Value) {
        let _ = self.cmd_tx.send(val.to_string());
    }

    fn text_messages(&self) -> Vec<Value> {
        self.text_frames.lock().unwrap().clone()
    }

    fn wait_for_text<F>(&self, timeout: Duration, mut pred: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            for msg in self.text_messages() {
                if pred(&msg) {
                    return msg;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "timed out waiting for expected WS message; received: {:?}",
            self.text_messages()
        );
    }
}

struct TestWsServer {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<Arc<WsConnHandle>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestWsServer {
    fn start() -> Self {
        let (addr_tx, addr_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let conns: Arc<Mutex<Vec<Arc<WsConnHandle>>>> = Arc::new(Mutex::new(Vec::new()));
        let conns_c = Arc::clone(&conns);

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                ))
                .await
                .unwrap();
                let _ = addr_tx.send(listener.local_addr().unwrap());

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else {
                                continue;
                            };
                            let conns_i = Arc::clone(&conns_c);
                            tokio::spawn(async move {
                                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                                    return;
                                };
                                let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
                                let text_frames = Arc::new(Mutex::new(Vec::new()));
                                let handle = Arc::new(WsConnHandle {
                                    cmd_tx,
                                    text_frames: Arc::clone(&text_frames),
                                });
                                conns_i.lock().unwrap().push(handle);

                                loop {
                                    tokio::select! {
                                        cmd = cmd_rx.recv() => {
                                            let Some(text) = cmd else {
                                                break;
                                            };
                                            if ws.send(Message::Text(text.into())).await.is_err() {
                                                break;
                                            }
                                        }
                                        incoming = ws.next() => {
                                            match incoming {
                                                Some(Ok(Message::Text(txt))) => {
                                                    if let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) {
                                                        text_frames.lock().unwrap().push(val);
                                                    }
                                                }
                                                Some(Ok(Message::Ping(p))) => {
                                                    let _ = ws.send(Message::Pong(p)).await;
                                                }
                                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                                    break;
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
            rt.shutdown_timeout(Duration::from_millis(100));
        });

        let addr = addr_rx.blocking_recv().unwrap();
        Self {
            addr,
            conns,
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        }
    }

    fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn wait_for_conn(&self, index: usize, timeout: Duration) -> Arc<WsConnHandle> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(c) = self.conns.lock().unwrap().get(index) {
                return Arc::clone(c);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for WS connection #{index}");
    }
}

impl Drop for TestWsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn fast_realtime_config() -> RealtimeConfig {
    RealtimeConfig {
        heartbeat_interval: Duration::from_millis(80),
        watch_interval: Duration::from_millis(30),
        ping_interval: Duration::from_secs(30),
        pong_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(2),
        backoff_initial: Duration::from_millis(20),
        backoff_max: Duration::from_millis(100),
        legacy_backoff: Duration::from_millis(100),
        stable_reset_duration: Duration::from_millis(100),
        tls_config_override: None,
        device_info_override: Some(None),
    }
}

fn build_service(
    api_url: &str,
    policy: ServicePlatformPolicy,
) -> (Arc<DingoService>, Arc<FakeHostBridge>, Arc<MockControlApi>) {
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let signer = TestSigner::from_seed([7u8; 32]);
    let op = OperatorConfigState::Configured(OperatorConfig {
        api_url: api_url.to_owned(),
        config_key: signer.public_key_bytes(),
    });
    let api = Arc::new(MockControlApi::new(signer, Arc::clone(&clock)));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::new(PersistedState::default()));
    let secret_store = Arc::new(MemorySecretStore::new());
    let svc = Arc::new(DingoService::new_with_options(
        op,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&host) as Arc<dyn HostBridge>,
        state_store,
        secret_store,
        clock,
        policy,
        None,
    ));
    (svc, host, api)
}

#[test]
fn ios_app_arms_diagnostics_but_yields_uploads_to_the_extension() {
    let (svc, host, api) = build_service("http://127.0.0.1:1", ServicePlatformPolicy::ios_app());

    let login = svc.handle_request(ClientRequest::Login {
        email: "alice@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.error.is_none());
    assert!(login.diagnostics);

    host.set_flows(
        2,
        vec![
            sample_flow("tcp-1", "api.example.com", "active", "tcp"),
            sample_flow("udp-1", "quic.example.com", "active", "udp"),
        ],
        true,
    );
    host.enqueue_diagnostics(vec![sample_diag()]);

    let conn = svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert_eq!(conn.active_tcp, 2);
    assert_eq!(conn.flows.len(), 2);
    assert!(conn.partial, "iOS app Snapshot must preserve partial=true");
    assert_eq!(conn.flows[0].domain, "api.example.com");
    assert_eq!(conn.flows[1].network.as_deref(), Some("udp"));

    assert!(svc.is_ws_yielded());
    host.enqueue_diagnostics(vec![sample_diag()]);
    let diag_snap = svc.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(diag_snap.diagnostics);
    assert_eq!(diag_snap.flows.len(), 2);
    assert!(diag_snap.partial);

    // Subsequent status poll still retains local flows + partial and sends zero remote diagnostics.
    host.enqueue_diagnostics(vec![sample_diag()]);
    let status = svc.handle_request(ClientRequest::Status);
    assert_eq!(status.active_tcp, 2);
    assert_eq!(status.flows.len(), 2);
    assert!(status.partial);
    assert!(status.diagnostics);
    assert!(
        api.received_diagnostics().is_empty(),
        "iOS app must never POST /v1/diagnostics"
    );
    assert!(
        host.seen_requests()
            .iter()
            .any(|r| { r.action == HostAction::Connect && r.diagnostics == Some(true) })
    );
}

#[test]
fn ios_extension_policy_is_aggregate_only_and_drops_local_flows_and_remote_diagnostics() {
    let (svc, host, api) =
        build_service("http://127.0.0.1:1", ServicePlatformPolicy::ios_extension());

    let login = svc.handle_request(ClientRequest::Login {
        email: "bob@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.error.is_none());
    assert!(!login.diagnostics);

    host.set_counters(12_345, 67_890);
    host.set_flows(
        3,
        vec![sample_flow("tcp-1", "secret.example.com", "active", "tcp")],
        true,
    );
    host.enqueue_diagnostics(vec![sample_diag()]);

    let conn = svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert_eq!(conn.uploaded, 12_345);
    assert_eq!(conn.downloaded, 67_890);
    assert_eq!(
        conn.active_tcp, 3,
        "extension keeps aggregate active_tcp count"
    );
    assert!(
        conn.flows.is_empty(),
        "extension Snapshot must remain aggregate-only (empty flows)"
    );
    assert!(!conn.partial);

    let diag_snap = svc.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(!diag_snap.diagnostics);
    assert!(diag_snap.flows.is_empty());

    let status = svc.handle_request(ClientRequest::Status);
    assert_eq!(status.active_tcp, 3);
    assert!(status.flows.is_empty());
    assert!(!status.partial);
    assert!(api.received_diagnostics().is_empty());
    assert!(
        host.seen_requests()
            .iter()
            .all(|r| r.diagnostics != Some(true))
    );
}

#[test]
fn ios_app_answers_watch_only_while_it_owns_the_socket() {
    // 1. iOS Extension connected over `/v1/events` with active flows on host:
    //    must send heartbeats (with aggregate activeTcp), ignore `watch: { enabled: true }`,
    //    and send ZERO `connections` frames (not even empty ones).
    {
        let ws = TestWsServer::start();
        let (svc, host, _api) = build_service(&ws.http_url(), ServicePlatformPolicy::ios_extension());
        let login = svc.handle_request(ClientRequest::Login {
            email: "ext@example.com".to_owned(),
            password: "pw".to_owned(),
        });
        assert!(login.error.is_none());

        host.set_counters(1000, 2000);
        host.set_flows(
            4,
            vec![sample_flow("tcp-ext", "private.example.com", "active", "tcp")],
            true,
        );
        let conn_snap = svc.handle_request(ClientRequest::Connect);
        assert_eq!(conn_snap.state, TunnelState::Connected);
        assert!(conn_snap.flows.is_empty());

        svc.start_realtime_with_config(fast_realtime_config());
        let conn = ws.wait_for_conn(0, Duration::from_secs(3));
        let hb = conn.wait_for_text(Duration::from_secs(2), |v| v["type"] == "heartbeat");
        assert_eq!(hb["state"], "connected");
        assert_eq!(hb["activeTcp"], 4);

        let status_before = host.status_call_count();
        conn.send_json(&json!({ "type": "watch", "enabled": true }));

        let _ = conn.wait_for_text(Duration::from_secs(2), |_| {
            conn.text_messages()
                .iter()
                .filter(|m| m["type"] == "heartbeat")
                .count()
                >= 2
        });
        std::thread::sleep(Duration::from_millis(120));

        let msgs = conn.text_messages();
        assert!(
            msgs.iter().all(|m| m["type"] != "connections"),
            "iOS extension must not emit any `connections` WS frame (even empty); got: {msgs:?}"
        );
        assert!(
            host.status_call_count() <= status_before + 3,
            "watch must not drive host polling on iOS extension"
        );
    }

    // 2. iOS Foreground App when disconnected (holding WS itself because tunnel is not active):
    {
        let ws = TestWsServer::start();
        let (svc, _host, _api) = build_service(&ws.http_url(), ServicePlatformPolicy::ios_app());
        let login = svc.handle_request(ClientRequest::Login {
            email: "app@example.com".to_owned(),
            password: "pw".to_owned(),
        });
        assert!(login.error.is_none());

        svc.start_realtime_with_config(fast_realtime_config());
        let conn = ws.wait_for_conn(0, Duration::from_secs(3));
        let hb = conn.wait_for_text(Duration::from_secs(2), |v| v["type"] == "heartbeat");
        assert_eq!(hb["state"], "disconnected");

        conn.send_json(&json!({ "type": "watch", "enabled": true }));
        let frame = conn.wait_for_text(Duration::from_secs(2), |v| v["type"] == "connections");
        assert_eq!(frame["flows"], json!([]));
        let connected = svc.handle_request(ClientRequest::Connect);
        assert_eq!(connected.state, TunnelState::Connected);
        assert!(svc.is_ws_yielded());
    }
}

#[test]
fn desktop_policy_keeps_local_flows_remote_diagnostics_and_ws_watch_unchanged() {
    verify_managed_service(ServicePlatformPolicy::desktop());
}

#[test]
fn android_vpn_uploads_once_and_answers_watch() {
    verify_managed_service(ServicePlatformPolicy::android());
}

fn verify_managed_service(policy: ServicePlatformPolicy) {
    let ws = TestWsServer::start();
    let (svc, host, api) = build_service(&ws.http_url(), policy);

    let login = svc.handle_request(ClientRequest::Login {
        email: "desk@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.error.is_none());
    assert!(
        login.diagnostics,
        "controller must auto-enable diagnostics on managed login"
    );

    host.set_flows(
        1,
        vec![sample_flow("tcp-desk", "desktop.example.com", "active", "tcp")],
        true,
    );
    host.enqueue_diagnostics(vec![sample_diag()]);

    let conn_snap = svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn_snap.state, TunnelState::Connected);
    assert_eq!(conn_snap.active_tcp, 1);
    assert_eq!(conn_snap.flows.len(), 1);
    assert!(conn_snap.partial);

    let status = svc.handle_request(ClientRequest::Status);
    assert_eq!(status.flows.len(), 1);
    assert!(status.partial);
    assert_eq!(
        api.received_diagnostics().len(),
        1,
        "controller must upload diagnostics batches"
    );

    svc.start_realtime_with_config(fast_realtime_config());
    let conn = ws.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn.wait_for_text(Duration::from_secs(2), |v| v["type"] == "heartbeat");

    conn.send_json(&json!({ "type": "watch", "enabled": true }));
    let watched = conn.wait_for_text(Duration::from_secs(2), |v| v["type"] == "connections");
    let flows = watched["flows"].as_array().expect("flows array");
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0]["domain"], "desktop.example.com");
    assert_eq!(watched["partial"], true);
    svc.reconcile_host_state();
    assert_eq!(api.received_diagnostics().len(), 1);
    let off = svc.handle_request(ClientRequest::Diagnostics { enabled: false });
    assert!(!off.diagnostics);
    host.enqueue_diagnostics(vec![sample_diag()]);
    svc.reconcile_host_state();
    assert_eq!(api.received_diagnostics().len(), 1);
}

#[test]
fn mobile_upgrade_preserves_explicit_opt_out_after_restart() {
    for policy in [
        ServicePlatformPolicy::android(),
        ServicePlatformPolicy::ios_app(),
    ] {
        let legacy = serde_json::from_value::<PersistedState>(json!({
            "deviceId": "00000000-0000-0000-0000-000000000001",
            "account": "alice@example.com",
            "reporting": false,
            "diagnosticsAuto": false,
            "minRevision": 0
        }))
        .unwrap();
        let state = Arc::new(MemoryStateStore::new(legacy));
        let secrets = Arc::new(MemorySecretStore::new());
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let signer = TestSigner::from_seed([7u8; 32]);
        let config_key = signer.public_key_bytes();
        let api = Arc::new(MockControlApi::new(signer, clock.clone()));
        let login = api
            .login(
                "",
                "alice@example.com",
                "pw",
                &state.load().unwrap().device_id,
            )
            .unwrap();
        secrets.set_token(&login.token).unwrap();
        let restart = || {
            DingoService::new_with_options(
                OperatorConfigState::Configured(OperatorConfig {
                    api_url: "http://127.0.0.1:1".into(),
                    config_key,
                }),
                api.clone(),
                Arc::new(FakeHostBridge::new()),
                state.clone(),
                secrets.clone(),
                clock.clone(),
                policy,
                None,
            )
        };
        let svc = restart();
        assert!(state.load().unwrap().diagnostics_auto);
        assert!(!state.load().unwrap().reporting);
        assert!(svc.handle_request(ClientRequest::Status).diagnostics);
        assert!(
            !svc.handle_request(ClientRequest::Diagnostics { enabled: false })
                .diagnostics
        );
        drop(svc);
        let svc = restart();
        assert!(!svc.handle_request(ClientRequest::Status).diagnostics);
        assert!(state.load().unwrap().diagnostics_opt_out);
        let relogin = svc.handle_request(ClientRequest::Login {
            email: "alice@example.com".into(),
            password: "pw".into(),
        });
        assert!(relogin.error.is_none());
        assert!(!relogin.diagnostics);
        assert!(
            svc.handle_request(ClientRequest::Diagnostics { enabled: true })
                .diagnostics
        );
        drop(svc);
        let svc = restart();
        assert!(svc.handle_request(ClientRequest::Status).diagnostics);
        svc.handle_request(ClientRequest::Diagnostics { enabled: false });
        let switched = svc.handle_request(ClientRequest::Login {
            email: "bob@example.com".into(),
            password: "pw".into(),
        });
        assert!(switched.diagnostics);
        assert!(!state.load().unwrap().diagnostics_opt_out);
    }
}
