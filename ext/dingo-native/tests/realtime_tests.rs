//! Automated unit and real local WebSocket / TLS (`ws://` & `wss://`) integration tests
//! for `dingo-native`'s realtime service worker, flow/diagnostics extensions, session
//! generation safety, and Weak service lifetime.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use dingo_native::api::{ApiError, ControlApi};
use dingo_native::config::{OperatorConfig, OperatorConfigState, build_signing_message};
use dingo_native::host::HostBridge;
use dingo_native::service::realtime::{
    MAX_LIVE_CONNECTIONS_BYTES, MAX_LIVE_CONNECTIONS_ROWS, RealtimeConfig, ServerEvent,
    build_connections_event, build_events_ws_url, compute_backoff, parse_server_event,
};
use dingo_native::service::{Clock, DingoService, REPORT_INTERVAL_MS};
use dingo_native::storage::{MemorySecretStore, MemoryStateStore, PersistedState, SecretStore};
use dingo_native::types::{
    ClientRequest, ConfigApiResponse, DeviceInfo, DiagnosticConnection, FlowRow, HostAction,
    HostRequest, HostResponse, LoginApiResponse, TunnelState,
};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use http::{Response, StatusCode};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request};

// ---------------------------------------------------------------------------
// Deterministic test doubles (clock, signer, host bridge, control API)
// ---------------------------------------------------------------------------

struct FakeClock {
    now_ms: AtomicU64,
}

impl FakeClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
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
    fail_next_reload: Mutex<Option<String>>,
    next_connect: Mutex<Option<HostResponse>>,
    reload_calls: AtomicUsize,
    disconnect_calls: AtomicUsize,
}

impl FakeHostBridge {
    fn new() -> Self {
        Self {
            state: Mutex::new(HostResponse::default()),
            fail_next_reload: Mutex::new(None),
            next_connect: Mutex::new(None),
            reload_calls: AtomicUsize::new(0),
            disconnect_calls: AtomicUsize::new(0),
        }
    }

    fn set_fail_next_reload(&self, reason: &str) {
        *self.fail_next_reload.lock().unwrap() = Some(reason.to_owned());
    }

    fn set_next_connect(&self, reply: HostResponse) {
        *self.next_connect.lock().unwrap() = Some(reply);
    }

    /// What later status polls read, as after an asynchronous tunnel start.
    fn set_reply(&self, reply: HostResponse) {
        *self.state.lock().unwrap() = reply;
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

    fn reload_count(&self) -> usize {
        self.reload_calls.load(Ordering::SeqCst)
    }

    fn disconnect_count(&self) -> usize {
        self.disconnect_calls.load(Ordering::SeqCst)
    }
}

impl HostBridge for FakeHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        let mut st = self.state.lock().unwrap();
        match req.action {
            HostAction::Connect => {
                if let Some(reply) = self.next_connect.lock().unwrap().take() {
                    *st = reply;
                    return st.clone();
                }
                st.state = TunnelState::Connected;
                st.connected_at = Some(1_700_000_000_000);
                st.revision = req.revision.unwrap_or(0);
                st.uploaded = 0;
                st.downloaded = 0;
                st.error = None;
            }
            HostAction::Reload => {
                self.reload_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(reason) = self.fail_next_reload.lock().unwrap().take() {
                    let mut failed = st.clone();
                    failed.error = Some(reason);
                    return failed;
                }
                if st.state == TunnelState::Connected {
                    st.revision = req.revision.unwrap_or(st.revision);
                    st.error = None;
                }
            }
            HostAction::Disconnect => {
                self.disconnect_calls.fetch_add(1, Ordering::SeqCst);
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
            HostAction::Probe => {
                let probe = req.probe.as_ref().expect("probe request");
                return HostResponse {
                    probe_result: Some(dingo_core::probe::ProbeResult {
                        id: probe.id.clone(),
                        results: vec![dingo_core::probe::ProbeRow {
                            node: probe.node.clone(),
                            ok: true,
                            latency_ms: Some(42),
                            checked_at: 1_700_000_000_000,
                            ..Default::default()
                        }],
                    }),
                    ..st.clone()
                };
            }
            HostAction::Status => {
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
    login_seq: AtomicU64,
    valid_token: Mutex<Option<String>>,
    revoked: AtomicBool,
    current_revision: AtomicU64,
    current_yaml: Mutex<String>,
    next_config_override: Mutex<Option<Result<ConfigApiResponse, ApiError>>>,
    reports: Mutex<Vec<dingo_native::types::TrafficReport>>,
    diagnostics: Mutex<Vec<Vec<DiagnosticConnection>>>,
    last_device_id: Mutex<Option<String>>,
}

impl MockControlApi {
    fn new(signer: TestSigner, clock: Arc<FakeClock>) -> Self {
        Self {
            signer,
            clock,
            login_seq: AtomicU64::new(0),
            valid_token: Mutex::new(None),
            revoked: AtomicBool::new(false),
            current_revision: AtomicU64::new(1),
            current_yaml: Mutex::new("mode: rule\nproxies: []\n".to_owned()),
            next_config_override: Mutex::new(None),
            reports: Mutex::new(Vec::new()),
            diagnostics: Mutex::new(Vec::new()),
            last_device_id: Mutex::new(None),
        }
    }

    fn bump_profile(&self, rev: u64, yaml: &str) {
        self.current_revision.store(rev, Ordering::SeqCst);
        *self.current_yaml.lock().unwrap() = yaml.to_owned();
    }

    fn set_next_config_override(&self, result: Result<ConfigApiResponse, ApiError>) {
        *self.next_config_override.lock().unwrap() = Some(result);
    }

    fn last_device_id(&self) -> String {
        self.last_device_id
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "dev-default".to_owned())
    }

    fn reports_count(&self) -> usize {
        self.reports.lock().unwrap().len()
    }

    fn received_diagnostics(&self) -> Vec<Vec<DiagnosticConnection>> {
        self.diagnostics.lock().unwrap().clone()
    }

    fn verify_token(&self, token: &str) -> Result<(), ApiError> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(ApiError::Unauthorized("token revoked".to_owned()));
        }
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
        let seq = self.login_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("tok-{seq}-{email}");
        *self.valid_token.lock().unwrap() = Some(token.clone());
        self.revoked.store(false, Ordering::SeqCst);
        *self.last_device_id.lock().unwrap() = Some(device_id.to_owned());
        Ok(LoginApiResponse {
            token,
            account: email.to_owned(),
        })
    }

    fn get_config(&self, _api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError> {
        self.verify_token(token)?;
        if let Some(override_res) = self.next_config_override.lock().unwrap().take() {
            return override_res;
        }
        let rev = self.current_revision.load(Ordering::SeqCst);
        let yaml = self.current_yaml.lock().unwrap().clone();
        let dev = self.last_device_id();
        Ok(self
            .signer
            .sign_config(&dev, rev, self.clock.now_secs() + 3600, &yaml))
    }

    fn post_report(
        &self,
        _api_url: &str,
        token: &str,
        report: &dingo_native::types::TrafficReport,
    ) -> Result<(), ApiError> {
        self.verify_token(token)?;
        self.reports.lock().unwrap().push(report.clone());
        Ok(())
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

// ---------------------------------------------------------------------------
// Real local WebSocket test server (`ws://127.0.0.1` and `wss://127.0.0.1`)
// ---------------------------------------------------------------------------

enum ServerCmd {
    SendText(String),
    SendPing(Vec<u8>),
    Close,
}

#[derive(Debug, Clone)]
enum RecordedFrame {
    Text(Value),
    Pong(Vec<u8>),
    Closed,
}

struct WsConnHandle {
    path: String,
    query: Option<String>,
    authorization: Option<String>,
    user_agent: Option<String>,
    cmd_tx: mpsc::UnboundedSender<ServerCmd>,
    frames: Arc<Mutex<Vec<RecordedFrame>>>,
    closed: Arc<AtomicBool>,
}

impl WsConnHandle {
    fn send_json(&self, val: &Value) {
        let _ = self.cmd_tx.send(ServerCmd::SendText(val.to_string()));
    }

    fn send_ping(&self, payload: &[u8]) {
        let _ = self.cmd_tx.send(ServerCmd::SendPing(payload.to_vec()));
    }

    fn close(&self) {
        let _ = self.cmd_tx.send(ServerCmd::Close);
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn frames_snapshot(&self) -> Vec<RecordedFrame> {
        self.frames.lock().unwrap().clone()
    }

    fn text_messages(&self) -> Vec<Value> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| match f {
                RecordedFrame::Text(v) => Some(v.clone()),
                _ => None,
            })
            .collect()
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

    fn wait_for_pong(&self, timeout: Duration, expected: &[u8]) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.frames_snapshot().iter().any(|f| match f {
                RecordedFrame::Pong(data) => data.as_slice() == expected,
                _ => false,
            }) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "timed out waiting for WS Pong({expected:?}); frames: {:?}",
            self.frames_snapshot()
        );
    }

    fn wait_closed(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_closed() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for WS connection to close");
    }
}

struct TestWsServer {
    addr: SocketAddr,
    upgrade_rejects: Arc<Mutex<VecDeque<StatusCode>>>,
    sticky_reject: Arc<Mutex<Option<StatusCode>>>,
    conns: Arc<Mutex<Vec<Arc<WsConnHandle>>>>,
    upgrade_attempts: Arc<AtomicUsize>,
    tls_handshake_failures: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestWsServer {
    fn start_plain() -> Self {
        Self::start_inner(None)
    }

    fn start_tls(tls_config: Arc<rustls::ServerConfig>) -> Self {
        Self::start_inner(Some(tls_config))
    }

    fn start_inner(tls_config: Option<Arc<rustls::ServerConfig>>) -> Self {
        let (addr_tx, addr_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let upgrade_rejects: Arc<Mutex<VecDeque<StatusCode>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let sticky_reject: Arc<Mutex<Option<StatusCode>>> = Arc::new(Mutex::new(None));
        let conns: Arc<Mutex<Vec<Arc<WsConnHandle>>>> = Arc::new(Mutex::new(Vec::new()));
        let upgrade_attempts = Arc::new(AtomicUsize::new(0));
        let tls_handshake_failures = Arc::new(AtomicUsize::new(0));

        let rejects_c = Arc::clone(&upgrade_rejects);
        let sticky_c = Arc::clone(&sticky_reject);
        let conns_c = Arc::clone(&conns);
        let attempts_c = Arc::clone(&upgrade_attempts);
        let tls_fail_c = Arc::clone(&tls_handshake_failures);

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
                let local_addr = listener.local_addr().unwrap();
                let _ = addr_tx.send(local_addr);

                let tls_acceptor = tls_config.map(TlsAcceptor::from);

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else {
                                continue;
                            };
                            let rejects_i = Arc::clone(&rejects_c);
                            let sticky_i = Arc::clone(&sticky_c);
                            let conns_i = Arc::clone(&conns_c);
                            let attempts_i = Arc::clone(&attempts_c);
                            let tls_fail_i = Arc::clone(&tls_fail_c);
                            let acceptor_i = tls_acceptor.clone();

                            tokio::spawn(async move {
                                if let Some(acceptor) = acceptor_i {
                                    match acceptor.accept(tcp).await {
                                        Ok(tls_stream) => {
                                            handle_ws_stream(
                                                tls_stream, rejects_i, sticky_i, conns_i, attempts_i,
                                            )
                                            .await;
                                        }
                                        Err(_) => {
                                            tls_fail_i.fetch_add(1, Ordering::SeqCst);
                                        }
                                    }
                                } else {
                                    handle_ws_stream(
                                        tcp, rejects_i, sticky_i, conns_i, attempts_i,
                                    )
                                    .await;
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
            upgrade_rejects,
            sticky_reject,
            conns,
            upgrade_attempts,
            tls_handshake_failures,
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        }
    }

    fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn https_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn push_reject(&self, status: StatusCode) {
        self.upgrade_rejects.lock().unwrap().push_back(status);
    }

    fn set_sticky_reject(&self, status: Option<StatusCode>) {
        *self.sticky_reject.lock().unwrap() = status;
    }

    fn upgrade_attempts(&self) -> usize {
        self.upgrade_attempts.load(Ordering::SeqCst)
    }

    fn tls_handshake_failures(&self) -> usize {
        self.tls_handshake_failures.load(Ordering::SeqCst)
    }

    fn conn_count(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    fn wait_for_conn(&self, index: usize, timeout: Duration) -> Arc<WsConnHandle> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let guard = self.conns.lock().unwrap();
            if let Some(c) = guard.get(index) {
                return Arc::clone(c);
            }
            drop(guard);
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "timed out waiting for WS connection #{index} (have {}, attempts {})",
            self.conn_count(),
            self.upgrade_attempts()
        );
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

async fn handle_ws_stream<S>(
    stream: S,
    rejects: Arc<Mutex<VecDeque<StatusCode>>>,
    sticky: Arc<Mutex<Option<StatusCode>>>,
    conns: Arc<Mutex<Vec<Arc<WsConnHandle>>>>,
    attempts: Arc<AtomicUsize>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let captured_path = Arc::new(Mutex::new(String::new()));
    let captured_query = Arc::new(Mutex::new(None::<String>));
    let captured_auth = Arc::new(Mutex::new(None::<String>));
    let captured_ua = Arc::new(Mutex::new(None::<String>));

    let path_c = Arc::clone(&captured_path);
    let query_c = Arc::clone(&captured_query);
    let auth_c = Arc::clone(&captured_auth);
    let ua_c = Arc::clone(&captured_ua);

    let ws_res = tokio_tungstenite::accept_hdr_async(stream, move |req: &Request, resp| {
        attempts.fetch_add(1, Ordering::SeqCst);
        *path_c.lock().unwrap() = req.uri().path().to_owned();
        *query_c.lock().unwrap() = req.uri().query().map(str::to_owned);
        *auth_c.lock().unwrap() = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        *ua_c.lock().unwrap() = req
            .headers()
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let reject_status = rejects
            .lock()
            .unwrap()
            .pop_front()
            .or_else(|| *sticky.lock().unwrap());
        if let Some(status) = reject_status {
            let mut err: ErrorResponse = Response::new(None);
            *err.status_mut() = status;
            return Err(err);
        }
        Ok(resp)
    })
    .await;

    let Ok(mut ws) = ws_res else {
        return;
    };

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let handle = Arc::new(WsConnHandle {
        path: captured_path.lock().unwrap().clone(),
        query: captured_query.lock().unwrap().clone(),
        authorization: captured_auth.lock().unwrap().clone(),
        user_agent: captured_ua.lock().unwrap().clone(),
        cmd_tx,
        frames: Arc::clone(&frames),
        closed: Arc::clone(&closed),
    });
    conns.lock().unwrap().push(handle);

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ServerCmd::SendText(txt)) => {
                        if ws.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ServerCmd::SendPing(data)) => {
                        if ws.send(Message::Ping(Bytes::from(data))).await.is_err() {
                            break;
                        }
                    }
                    Some(ServerCmd::Close) | None => {
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }
            msg = ws.next() => {
                match msg {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) {
                            frames.lock().unwrap().push(RecordedFrame::Text(val));
                        }
                    }
                    Some(Ok(Message::Pong(data))) => {
                        frames.lock().unwrap().push(RecordedFrame::Pong(data.to_vec()));
                    }
                    Some(Ok(Message::Ping(_))) => {
                        let _ = ws.flush().await;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    closed.store(true, Ordering::SeqCst);
    frames.lock().unwrap().push(RecordedFrame::Closed);
}

fn fast_realtime_config() -> RealtimeConfig {
    RealtimeConfig {
        heartbeat_interval: Duration::from_millis(120),
        watch_interval: Duration::from_millis(80),
        ping_interval: Duration::from_secs(30),
        pong_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(3),
        backoff_initial: Duration::from_millis(40),
        backoff_max: Duration::from_millis(150),
        legacy_backoff: Duration::from_millis(150),
        stable_reset_duration: Duration::from_millis(50),
        tls_config_override: None,
        device_info_override: None,
    }
}

type TestServiceBundle = (
    Arc<DingoService>,
    Arc<MockControlApi>,
    Arc<FakeHostBridge>,
    Arc<MemorySecretStore>,
    Arc<FakeClock>,
);

fn build_service_for_url(api_url: &str, seed: u8) -> TestServiceBundle {
    let signer = TestSigner::from_seed([seed; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, Arc::clone(&clock)));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: format!("11111111-2222-4333-8444-{seed:012}"),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());
    let operator = OperatorConfigState::Configured(OperatorConfig {
        api_url: api_url.to_owned(),
        config_key: pub_key,
    });
    let svc = Arc::new(DingoService::new(
        operator,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&host) as Arc<dyn HostBridge>,
        state_store,
        Arc::clone(&secret_store) as Arc<dyn SecretStore>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    (svc, api, host, secret_store, clock)
}

fn wait_until<F>(timeout: Duration, mut pred: F, msg: &str)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out: {msg}");
}

// ---------------------------------------------------------------------------
// 1. Unit tests: URL validation, event parsing, bounded snapshots, backoff
// ---------------------------------------------------------------------------

#[test]
fn ws_url_derivation_enforces_wss_and_loopback_only() {
    assert_eq!(
        build_events_ws_url("https://api.example.com")
            .unwrap()
            .as_str(),
        "wss://api.example.com/v1/events"
    );
    assert_eq!(
        build_events_ws_url("https://api.example.com/dingo/")
            .unwrap()
            .as_str(),
        "wss://api.example.com/dingo/v1/events"
    );
    assert_eq!(
        build_events_ws_url("http://127.0.0.1:8787")
            .unwrap()
            .as_str(),
        "ws://127.0.0.1:8787/v1/events"
    );
    assert_eq!(
        build_events_ws_url("http://localhost:8787")
            .unwrap()
            .as_str(),
        "ws://localhost:8787/v1/events"
    );
    assert_eq!(
        build_events_ws_url("http://[::1]:8787").unwrap().as_str(),
        "ws://[::1]:8787/v1/events"
    );

    assert!(build_events_ws_url("http://api.example.com").is_err());
    assert!(build_events_ws_url("https://user:pass@api.example.com").is_err());
    assert!(build_events_ws_url("https://api.example.com?token=secret").is_err());
    assert!(build_events_ws_url("https://api.example.com#frag").is_err());
    assert!(build_events_ws_url("ftp://api.example.com").is_err());
}

#[test]
fn parse_server_event_accepts_only_typed_contract_events_and_rejects_arbitrary_commands() {
    assert_eq!(
        parse_server_event(r#"{"type":"config.updated","revision":42}"#),
        Some(ServerEvent::ConfigUpdated { revision: 42 })
    );
    assert_eq!(
        parse_server_event(r#"{"type":"session.revoked"}"#),
        Some(ServerEvent::SessionRevoked)
    );
    assert_eq!(
        parse_server_event(r#"{"type":"watch","enabled":true}"#),
        Some(ServerEvent::Watch { enabled: true })
    );
    assert_eq!(
        parse_server_event(r#"{"type":"watch","enabled":false}"#),
        Some(ServerEvent::Watch { enabled: false })
    );

    // No arbitrary commands or malformed payloads accepted.
    assert_eq!(
        parse_server_event(r#"{"type":"exec","cmd":"whoami"}"#),
        None
    );
    assert_eq!(
        parse_server_event(r#"{"type":"watch","enabled":"yes"}"#),
        None
    );
    assert_eq!(
        parse_server_event(r#"{"type":"config.updated","revision":-1}"#),
        None
    );
    assert_eq!(parse_server_event("not json"), None);
}

#[test]
fn connections_snapshot_bounds_128_active_rows_and_192kib_and_excludes_closed() {
    let mut rows = Vec::new();
    // Closed row must be excluded from live active snapshot.
    rows.push(FlowRow {
        detail: None,
        id: "closed-row".to_owned(),
        started_at: 1000,
        ended_at: 2000,
        domain: "closed.example.test".to_owned(),
        rule: "DIRECT".to_owned(),
        policy: "DIRECT".to_owned(),
        outbound: "DIRECT".to_owned(),
        route: Vec::new(),
        uploaded: 10,
        downloaded: 20,
        count: 1,
        network: Some("tcp".to_owned()),
        status: Some("closed".to_owned()),
        latency_ms: Some(12),
    });
    for i in 0..160u64 {
        rows.push(FlowRow {
            detail: None,
            id: format!("active-{i}"),
            started_at: 2000 + i,
            ended_at: 0,
            domain: format!("host-{i}.example.test"),
            rule: "PROXY".to_owned(),
            policy: "PROXY".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 100,
            downloaded: 200,
            count: 1,
            network: Some("TCP".to_owned()),
            status: Some("ACTIVE".to_owned()),
            latency_ms: Some(15),
        });
    }

    let (ev, json) = build_connections_event(rows, false);
    assert!(json.len() <= MAX_LIVE_CONNECTIONS_BYTES);
    match ev {
        dingo_native::service::realtime::ClientEvent::Connections { flows, partial } => {
            assert_eq!(flows.len(), MAX_LIVE_CONNECTIONS_ROWS);
            assert!(partial, "truncation over 128 rows must set partial=true");
            assert!(flows.iter().all(|f| f.ended_at == 0));
            assert!(flows.iter().all(|f| f.network.as_deref() == Some("tcp")));
            assert!(flows.iter().all(|f| f.status.as_deref() == Some("active")));
            assert!(flows.iter().all(|f| f.id != "closed-row"));
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Backoff stays strictly within [1ms, max] even for large attempt counts.
    for attempt in 0..32 {
        let d = compute_backoff(attempt, Duration::from_secs(1), Duration::from_secs(60));
        assert!(d >= Duration::from_millis(1));
        assert!(d <= Duration::from_secs(60));
    }
}

// ---------------------------------------------------------------------------
// 2. Extended FlowRow & DiagnosticConnection sanitization + HTTP compatibility
// ---------------------------------------------------------------------------

#[test]
fn extended_flow_and_diagnostics_metadata_sanitizes_allowlisted_fields_and_preserves_legacy_http() {
    let (svc, api, host, _secrets, clock) = build_service_for_url("https://control.example.test", 11);

    let login = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.reporting);
    assert!(login.diagnostics);

    let conn = svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);

    // 1. FlowRow sanitization: normalizes tcp/udp & status, strips disallowed error/IP/URL labels,
    //    never fabricates latency, clears "active" when ended.
    host.set_flows(
        2,
        vec![
            FlowRow {
                detail: None,
                id: "live-udp".to_owned(),
                started_at: clock.now_ms(),
                ended_at: 0,
                domain: "dns.example.test".to_owned(),
                rule: "DOMAIN-SUFFIX".to_owned(),
                policy: "PROXY".to_owned(),
                outbound: "HK-01".to_owned(),
                route: Vec::new(),
                uploaded: 64,
                downloaded: 128,
                count: 1,
                network: Some("UDP".to_owned()),
                status: Some("ACTIVE".to_owned()),
                latency_ms: Some(0),
            },
            FlowRow {
                detail: None,
                id: "closed-sanitized".to_owned(),
                started_at: clock.now_ms() - 500,
                ended_at: clock.now_ms(),
                domain: "api.example.test".to_owned(),
                rule: "[::1]".to_owned(),
                policy: "https://secret.example/x".to_owned(),
                outbound: "10.0.0.1:443".to_owned(),
                route: Vec::new(),
                uploaded: 10,
                downloaded: 20,
                count: 1,
                network: Some("icmp".to_owned()),
                status: Some("active".to_owned()),
                latency_ms: None,
            },
            FlowRow {
                detail: None,
                id: "failed-raw-err".to_owned(),
                started_at: clock.now_ms() - 400,
                ended_at: clock.now_ms(),
                domain: "timeout.example.test".to_owned(),
                rule: "MATCH".to_owned(),
                policy: "PROXY".to_owned(),
                outbound: "US-01".to_owned(),
                route: Vec::new(),
                uploaded: 0,
                downloaded: 0,
                count: 1,
                network: Some("tcp".to_owned()),
                status: Some("dial error: 192.168.1.5".to_owned()),
                latency_ms: Some(3000),
            },
        ],
        false,
    );

    // 2. DiagnosticConnection sanitization:
    //    - Valid ended sample with new optional fields passes through normalized.
    //    - Unended (`ended_at == 0`) or `status: "active"` or hex dotted IPv4 or `[::1]` route REJECTED.
    //    - Invalid optional label / unknown status dropped to None (never leaks raw error/URL/IP).
    //    - Legacy sample with all optional fields None still works cleanly (omits None keys on wire).
    host.enqueue_diagnostics(vec![
        DiagnosticConnection {
            detail: None,
            id: uuid::Uuid::new_v4().to_string(),
            started_at: clock.now_ms() - 500,
            ended_at: clock.now_ms(),
            domain: "Ended.Example.Test.".to_owned(),
            uploaded: 500,
            downloaded: 1500,
            route: vec!["PROXY".to_owned(), "JP-01".to_owned()],
            rule: Some("DOMAIN-SUFFIX".to_owned()),
            policy: Some("PROXY".to_owned()),
            outbound: Some("JP-01".to_owned()),
            network: Some("TCP".to_owned()),
            status: Some("TIMEOUT".to_owned()),
            latency_ms: Some(42),
        },
        // Must be dropped: status="active" is not ended.
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: clock.now_ms() - 500,
            ended_at: clock.now_ms(),
            domain: "active-not-ended.example.test".to_owned(),
            uploaded: 10,
            downloaded: 20,
            route: vec!["DIRECT".to_owned()],
            status: Some("active".to_owned()),
            ..DiagnosticConnection::default()
        },
        // Must be dropped: ended_at == 0 is not ended.
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 0,
            ended_at: 0,
            domain: "zero-ended.example.test".to_owned(),
            uploaded: 10,
            downloaded: 20,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        // Must be dropped: mixed-radix hex dotted IPv4.
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: clock.now_ms() - 200,
            ended_at: clock.now_ms(),
            domain: "0x7f.0.0.1".to_owned(),
            uploaded: 10,
            downloaded: 20,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        // Must be dropped: bracketed IPv6 in route.
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: clock.now_ms() - 200,
            ended_at: clock.now_ms(),
            domain: "badroute.example.test".to_owned(),
            uploaded: 10,
            downloaded: 20,
            route: vec!["[::1]".to_owned()],
            ..DiagnosticConnection::default()
        },
        // Valid legacy sample with unsafe optional metadata -> unsafe optional fields stripped to None.
        DiagnosticConnection {
            detail: None,
            id: uuid::Uuid::new_v4().to_string(),
            started_at: clock.now_ms() - 100,
            ended_at: clock.now_ms(),
            domain: "legacy.example.test".to_owned(),
            uploaded: 11,
            downloaded: 22,
            route: vec!["DIRECT".to_owned()],
            rule: Some("https://evil.example/leak".to_owned()),
            policy: Some("user@secret".to_owned()),
            outbound: Some("[::1]".to_owned()),
            network: Some("sctp".to_owned()),
            status: Some("raw error text".to_owned()),
            latency_ms: None,
        },
    ]);

    let snap = svc.handle_request(ClientRequest::Status);
    let live_row = snap.flows.iter().find(|f| f.id == "live-udp").unwrap();
    assert_eq!(live_row.network.as_deref(), Some("udp"));
    assert_eq!(live_row.status.as_deref(), Some("active"));
    assert_eq!(live_row.latency_ms, Some(0));

    let closed_row = snap.flows.iter().find(|f| f.id == "closed-sanitized").unwrap();
    assert_eq!(closed_row.rule, "");
    assert_eq!(closed_row.policy, "");
    assert_eq!(closed_row.outbound, "");
    assert_eq!(closed_row.network, None);
    assert_eq!(
        closed_row.status, None,
        "ended flow must drop 'active' without inferring 'closed'"
    );
    assert_eq!(closed_row.latency_ms, None);

    let failed_row = snap.flows.iter().find(|f| f.id == "failed-raw-err").unwrap();
    assert_eq!(failed_row.status, None, "raw error text must never pass status allowlist");
    assert_eq!(failed_row.latency_ms, Some(3000));

    let batches = api.received_diagnostics();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 2);

    let first = &batches[0][0];
    assert_eq!(first.domain, "ended.example.test");
    assert_eq!(first.rule.as_deref(), Some("DOMAIN-SUFFIX"));
    assert_eq!(first.policy.as_deref(), Some("PROXY"));
    assert_eq!(first.outbound.as_deref(), Some("JP-01"));
    assert_eq!(first.network.as_deref(), Some("tcp"));
    assert_eq!(first.status.as_deref(), Some("timeout"));
    assert_eq!(first.latency_ms, Some(42));

    let second = &batches[0][1];
    assert_eq!(second.domain, "legacy.example.test");
    assert_eq!(second.rule, None);
    assert_eq!(second.policy, None);
    assert_eq!(second.outbound, None);
    assert_eq!(second.network, None);
    assert_eq!(second.status, None);
    assert_eq!(second.latency_ms, None);
    let wire_second = serde_json::to_string(second).unwrap();
    assert!(!wire_second.contains("evil.example"));
    assert!(!wire_second.contains("latencyMs"));
}

// ---------------------------------------------------------------------------
// 3. Real local WebSocket (`ws://127.0.0.1`) integration tests
// ---------------------------------------------------------------------------

#[test]
fn real_ws_auth_header_heartbeat_state_changes_watch_snapshots_ping_pong_and_http_fallback() {
    let server = TestWsServer::start_plain();
    let (svc, api, host, _secrets, clock) = build_service_for_url(&server.http_url(), 21);
    svc.start_realtime_with_config(fast_realtime_config());
    // Calling start_realtime a second time is a safe idempotent no-op.
    svc.start_realtime();

    // Before login: worker must NOT attempt any WebSocket connection.
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(server.upgrade_attempts(), 0);

    let login = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.error.is_none());

    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    assert_eq!(conn.path, "/v1/events");
    assert_eq!(conn.query, None, "bearer token must NEVER appear in WS URL query");
    assert_eq!(
        conn.authorization.as_deref(),
        Some("Bearer tok-1-alice@example.test")
    );
    assert_eq!(
        conn.user_agent.as_deref(),
        Some(dingo_native::user_agent()),
        "WS upgrade must send shared runtime User-Agent"
    );

    // Initial heartbeat immediately reflects disconnected rev 1.
    let hb0 = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    assert_eq!(hb0["state"], "disconnected");
    assert_eq!(hb0["revision"], 1);
    assert_eq!(hb0["activeTcp"], 0);

    // Connect tunnel -> immediate state-change heartbeat arrives.
    let connected = svc.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);
    let hb1 = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected"
    });
    assert_eq!(hb1["revision"], 1);
    assert_eq!(hb1["capabilities"], serde_json::json!(["probe"]));

    // A probe for the applied revision reaches the host; another revision never does.
    conn.send_json(&serde_json::json!(
        {"type": "probe", "id": "p-1", "revision": 1, "kind": "node", "node": "SG-01"}
    ));
    let answered = conn.wait_for_text(Duration::from_secs(2), |m| m["id"] == "p-1");
    assert_eq!(answered["type"], "probe.result");
    assert_eq!(answered["results"][0]["node"], "SG-01");
    assert_eq!(answered["results"][0]["latencyMs"], 42);
    assert!(answered.get("error").is_none());
    conn.send_json(&serde_json::json!(
        {"type": "probe", "id": "p-2", "revision": 9, "kind": "all"}
    ));
    let refused = conn.wait_for_text(Duration::from_secs(2), |m| m["id"] == "p-2");
    assert_eq!(refused["error"], "revision");

    // Populate active + closed flows, verify NO `connections` sent while watch is false.
    let mut mixed_flows = vec![FlowRow {
        detail: None,
        id: "ended-only".to_owned(),
        started_at: clock.now_ms() - 100,
        ended_at: clock.now_ms(),
        domain: "ended.example.test".to_owned(),
        rule: "DIRECT".to_owned(),
        policy: "DIRECT".to_owned(),
        outbound: "DIRECT".to_owned(),
        route: Vec::new(),
        uploaded: 10,
        downloaded: 20,
        count: 1,
        network: Some("tcp".to_owned()),
        status: Some("closed".to_owned()),
        latency_ms: Some(5),
    }];
    for i in 0..140u64 {
        mixed_flows.push(FlowRow {
            detail: None,
            id: format!("live-{i}"),
            started_at: clock.now_ms() + i,
            ended_at: 0,
            domain: format!("live-{i}.example.test"),
            rule: "PROXY".to_owned(),
            policy: "PROXY".to_owned(),
            outbound: "SG-01".to_owned(),
            route: Vec::new(),
            uploaded: 50,
            downloaded: 100,
            count: 1,
            network: Some("tcp".to_owned()),
            status: Some("active".to_owned()),
            latency_ms: Some(20),
        });
    }
    host.set_flows(140, mixed_flows, false);
    host.set_counters(5_000, 12_000);
    std::thread::sleep(Duration::from_millis(160));
    assert!(
        conn.text_messages().iter().all(|m| m["type"] != "connections"),
        "must not send connections frames before watch is enabled"
    );

    // Enable watch -> bounded active-only snapshot (<=128 rows, partial=true) arrives promptly.
    conn.send_json(&serde_json::json!({"type": "watch", "enabled": true}));
    let live_msg = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "connections" && m["flows"].as_array().is_some_and(|a| !a.is_empty())
    });
    let flows = live_msg["flows"].as_array().unwrap();
    assert_eq!(flows.len(), MAX_LIVE_CONNECTIONS_ROWS);
    assert_eq!(live_msg["partial"], true);
    assert!(flows.iter().all(|f| f["endedAt"] == 0));
    assert_eq!(flows[0]["network"], "tcp");
    assert_eq!(flows[0]["status"], "active");
    assert_eq!(flows[0]["latencyMs"], 20);

    // Disable watch -> connections messages stop.
    conn.send_json(&serde_json::json!({"type": "watch", "enabled": false}));
    // Frames are handled in order, so this reply proves the client has processed the
    // disable and already written any snapshot it was going to send before it.
    conn.send_json(&serde_json::json!(
        {"type": "probe", "id": "p-unwatched", "revision": 1, "kind": "node", "node": "SG-01"}
    ));
    conn.wait_for_text(Duration::from_secs(2), |m| m["id"] == "p-unwatched");
    let count_after_unwatch = conn
        .text_messages()
        .iter()
        .filter(|m| m["type"] == "connections")
        .count();
    std::thread::sleep(Duration::from_millis(220));
    let count_later = conn
        .text_messages()
        .iter()
        .filter(|m| m["type"] == "connections")
        .count();
    assert_eq!(
        count_after_unwatch, count_later,
        "connections snapshots must stop once watch is disabled"
    );

    // Server Ping -> client flushes matching Pong.
    conn.send_ping(b"dingo-ping-1");
    conn.wait_for_pong(Duration::from_secs(2), b"dingo-ping-1");

    // HTTP aggregate traffic reporting + diagnostics fallback remain active alongside WS.
    host.enqueue_diagnostics(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: clock.now_ms(),
        ended_at: clock.now_ms() + 100,
        domain: "parallel-http.example.test".to_owned(),
        uploaded: 100,
        downloaded: 200,
        route: vec!["SG-01".to_owned()],
        network: Some("tcp".to_owned()),
        status: Some("closed".to_owned()),
        latency_ms: Some(18),
        ..DiagnosticConnection::default()
    }]);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    // A status read that meets a background host refresh returns the cached snapshot, so
    // one call does not guarantee that the report and samples have been sent yet.
    wait_until(
        Duration::from_secs(2),
        || {
            let _ = svc.handle_request(ClientRequest::Status);
            api.reports_count() >= 1
                && api
                    .received_diagnostics()
                    .iter()
                    .flatten()
                    .any(|c| c.domain == "parallel-http.example.test")
        },
        "HTTP traffic report and diagnostics must be sent alongside WS",
    );
}

#[test]
fn real_ws_config_updated_reports_truthful_applied_and_failed_without_sensitive_errors() {
    let server = TestWsServer::start_plain();
    let (svc, api, host, _secrets, clock) = build_service_for_url(&server.http_url(), 22);
    svc.start_realtime_with_config(fast_realtime_config());

    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc.handle_request(ClientRequest::Connect);
    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected" && m["revision"] == 1
    });

    // 1. Valid signed rev 2 -> re-fetches, reloads tunnel, reports config.applied rev 2.
    api.bump_profile(2, "mode: rule\nproxies:\n  - name: jp\n");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 2}));
    let applied = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.applied" && m["revision"] == 2
    });
    assert_eq!(applied, serde_json::json!({"type": "config.applied", "revision": 2}));
    assert_eq!(svc.handle_request(ClientRequest::Status).revision, 2);

    // 2. Host reload fails on rev 3 -> keeps rev 2, reports config.failed rev 3 with NO error text.
    api.bump_profile(3, "mode: rule\nproxies:\n  - name: broken\n");
    host.set_fail_next_reload("sensitive internal yaml parse error at secret-node");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 3}));
    let failed_reload = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.failed" && m["revision"] == 3
    });
    assert_eq!(
        failed_reload,
        serde_json::json!({"type": "config.failed", "revision": 3,
            "resource": "config", "stage": "apply", "reason": "invalid"}),
        "config.failed carries closed values only, never raw error text"
    );
    assert_eq!(svc.handle_request(ClientRequest::Status).revision, 2);

    // 3. Invalid Ed25519 signature on rev 4 -> rejected before reload, reports config.failed rev 4.
    let reloads_before = host.reload_count();
    let bad_signer = TestSigner::from_seed([99u8; 32]);
    let dev = api.last_device_id();
    api.set_next_config_override(Ok(bad_signer.sign_config(
        &dev,
        4,
        clock.now_secs() + 3600,
        "mode: rule\n",
    )));
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 4}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.failed" && m["revision"] == 4
    });
    assert_eq!(
        host.reload_count(),
        reloads_before,
        "invalid signature must never invoke host reload"
    );

    // 4. Rollback to rev 1 (< min_revision 2) -> rejected, reports config.failed rev 1.
    api.bump_profile(1, "mode: rule\n");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 1}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.failed" && m["revision"] == 1
    });
    assert_eq!(svc.handle_request(ClientRequest::Status).revision, 2);

    // 5. Server pushes rev 9 while HTTP returns stale rev 2 -> must NOT lie with config.applied(9).
    api.bump_profile(2, "mode: rule\nproxies:\n  - name: jp\n");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 9}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.failed" && m["revision"] == 9
    });
    assert!(
        !conn
            .text_messages()
            .iter()
            .any(|m| m["type"] == "config.applied" && m["revision"] == 9)
    );
}

const ENGINE_REJECTION: &str =
    "engine start failed: stage=start resource=asn-mmdb reason=file-missing";

fn connecting() -> HostResponse {
    HostResponse {
        state: TunnelState::Connecting,
        ..HostResponse::default()
    }
}

fn login(svc: &DingoService, email: &str) {
    let _ = svc.handle_request(ClientRequest::Login {
        email: email.to_owned(),
        password: "pw".to_owned(),
    });
}

fn failures(conn: &WsConnHandle) -> Vec<serde_json::Value> {
    conn.text_messages()
        .into_iter()
        .filter(|m| m["type"] == "config.failed")
        .collect()
}

/// Lets several heartbeats, and the status polls behind them, run.
fn settle() {
    std::thread::sleep(Duration::from_millis(500));
}

#[test]
fn real_ws_engine_rejection_at_connect_is_reported_once_and_not_as_applied() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 31);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));

    host.set_next_connect(HostResponse::error(ENGINE_REJECTION));
    let _ = svc.handle_request(ClientRequest::Connect);
    let failed = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "config.failed");
    assert_eq!(
        failed,
        serde_json::json!({"type": "config.failed", "revision": 1,
            "resource": "geoData", "stage": "apply", "reason": "fileMissing"})
    );

    // The same revision pushed again must not turn into config.applied while disconnected.
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 1}));
    settle();
    let _ = svc.handle_request(ClientRequest::Status);
    settle();
    assert_eq!(failures(&conn).len(), 1, "status polls must not repeat it");
    let messages = conn.text_messages();
    let after = messages.iter().skip_while(|m| m["type"] != "config.failed");
    for message in after {
        assert_ne!(message["type"], "config.applied");
        if message["type"] == "heartbeat" {
            assert_eq!(message["revision"], 0, "{message}");
        }
    }

    // A later successful connect clears it and reports the revision again.
    let _ = svc.handle_request(ClientRequest::Connect);
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected" && m["revision"] == 1
    });
    assert_eq!(failures(&conn).len(), 1);
}

#[test]
fn real_ws_late_engine_rejection_is_attributed_to_the_connecting_revision() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 32);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));

    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    settle();
    assert!(failures(&conn).is_empty());

    host.set_reply(HostResponse::error(ENGINE_REJECTION));
    let _ = svc.handle_request(ClientRequest::Status);
    let failed = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "config.failed");
    assert_eq!(failed["revision"], 1);
    settle();
    assert_eq!(failures(&conn).len(), 1);

    // Another account never inherits the previous account's failure.
    let _ = svc.handle_request(ClientRequest::Logout);
    host.set_reply(HostResponse::default());
    login(&svc, "bob@example.test");
    let next = server.wait_for_conn(1, Duration::from_secs(3));
    let _ = next.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    settle();
    assert!(failures(&next).is_empty());
}

#[test]
fn real_ws_rejection_after_a_long_connect_is_still_attributed_once() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, _secrets, clock) = build_service_for_url(&server.http_url(), 35);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));

    let pending = HostResponse {
        revision: 1,
        ..connecting()
    };
    host.set_next_connect(pending);
    let _ = svc.handle_request(ClientRequest::Connect);
    for _ in 0..3 {
        clock.advance_ms(90_000);
        let _ = svc.handle_request(ClientRequest::Status);
    }

    host.set_reply(HostResponse::error(ENGINE_REJECTION));
    clock.advance_ms(90_000);
    let _ = svc.handle_request(ClientRequest::Status);
    let failed = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "config.failed");
    assert_eq!(failed["revision"], 1);
    let _ = svc.handle_request(ClientRequest::Status);
    settle();
    assert_eq!(failures(&conn).len(), 1);
}

#[test]
fn real_ws_expired_or_restarted_connects_are_not_attributed() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, _secrets, clock) = build_service_for_url(&server.http_url(), 36);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    let poll = |reply: HostResponse| {
        host.set_reply(reply);
        let _ = svc.handle_request(ClientRequest::Status);
    };

    // A later Connecting reply cannot revive an expired attempt. The heartbeat polls too, so
    // the host must not read as connecting while the clock moves.
    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    host.set_reply(HostResponse::default());
    clock.advance_ms(121_000);
    poll(connecting());
    poll(HostResponse::error(ENGINE_REJECTION));

    // The tunnel stopped, then the system started it again.
    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    poll(HostResponse::default());
    poll(connecting());
    poll(HostResponse::error(ENGINE_REJECTION));

    // Another revision connecting is not this attempt either.
    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    poll(HostResponse {
        revision: 2,
        ..connecting()
    });
    poll(connecting());
    poll(HostResponse::error(ENGINE_REJECTION));

    settle();
    assert!(failures(&conn).is_empty(), "{:?}", failures(&conn));
}

#[test]
fn real_ws_cancel_permission_and_disconnect_are_not_config_failures() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 33);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));

    for message in [
        "VPN permission was not granted; the connection was cancelled.",
        "VPN tunnel closed unexpectedly: connection reset",
    ] {
        host.set_next_connect(HostResponse::error(message));
        let _ = svc.handle_request(ClientRequest::Connect);
        settle();
    }

    // An engine error that only appears after the user cancelled is ignored.
    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    let _ = svc.handle_request(ClientRequest::Disconnect);
    host.set_reply(HostResponse::error(ENGINE_REJECTION));
    let _ = svc.handle_request(ClientRequest::Status);
    settle();
    assert!(failures(&conn).is_empty(), "{:?}", failures(&conn));
}

#[test]
fn real_ws_engine_rejection_of_a_replaced_revision_is_dropped() {
    let server = TestWsServer::start_plain();
    let (svc, api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 34);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let conn = server.wait_for_conn(0, Duration::from_secs(3));

    host.set_next_connect(connecting());
    let _ = svc.handle_request(ClientRequest::Connect);
    api.bump_profile(2, "mode: rule\nproxies:\n  - name: jp\n");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 2}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.applied" && m["revision"] == 2
    });

    host.set_reply(HostResponse::error(ENGINE_REJECTION));
    let _ = svc.handle_request(ClientRequest::Status);
    settle();
    assert!(failures(&conn).is_empty(), "{:?}", failures(&conn));
}

#[test]
fn real_ws_session_revoked_and_401_upgrade_immediately_sign_out_and_disconnect() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, secrets, _clock) = build_service_for_url(&server.http_url(), 23);
    svc.start_realtime_with_config(fast_realtime_config());

    // Part A: Server pushes `session.revoked` while connected.
    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc.handle_request(ClientRequest::Connect);
    let conn0 = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn0.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected"
    });

    conn0.send_json(&serde_json::json!({"type": "session.revoked"}));
    conn0.wait_closed(Duration::from_secs(2));
    wait_until(
        Duration::from_secs(2),
        || secrets.get_token().unwrap().is_none() && host.disconnect_count() >= 1,
        "session.revoked must disconnect tunnel and wipe token immediately",
    );
    let after_revoke = svc.handle_request(ClientRequest::Status);
    assert_eq!(after_revoke.state, TunnelState::Disconnected);
    assert!(after_revoke.account.is_none());
    assert!(after_revoke.error.as_deref().unwrap_or("").contains("revoked"));

    // Must not reconnect while signed out.
    let attempts_after_revoke = server.upgrade_attempts();
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(server.upgrade_attempts(), attempts_after_revoke);

    // Part B: HTTP 401 on WebSocket upgrade immediately revokes the session too.
    server.set_sticky_reject(Some(StatusCode::UNAUTHORIZED));
    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc.handle_request(ClientRequest::Connect);
    wait_until(
        Duration::from_secs(2),
        || secrets.get_token().unwrap().is_none(),
        "HTTP 401 on WS upgrade must revoke credentials immediately",
    );
    let snap_401 = svc.handle_request(ClientRequest::Status);
    assert_eq!(snap_401.state, TunnelState::Disconnected);
    assert!(snap_401.account.is_none());
    assert!(snap_401.error.as_deref().unwrap_or("").contains("revoked"));
}

#[test]
fn real_ws_reconnects_with_backoff_and_reconciles_missed_revision() {
    let server = TestWsServer::start_plain();
    let (svc, api, _host, _secrets, _clock) = build_service_for_url(&server.http_url(), 24);
    svc.start_realtime_with_config(fast_realtime_config());

    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc.handle_request(ClientRequest::Connect);
    let conn0 = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn0.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["revision"] == 1
    });

    // Simulate temporary outage (two 503 upgrades) while admin publishes rev 2.
    api.bump_profile(2, "mode: rule\nproxies:\n  - name: reconciled\n");
    server.push_reject(StatusCode::SERVICE_UNAVAILABLE);
    server.push_reject(StatusCode::SERVICE_UNAVAILABLE);
    conn0.close();

    // Worker backs off through both 503s, reconnects, and reconciles rev 2 automatically.
    let conn1 = server.wait_for_conn(1, Duration::from_secs(3));
    assert!(server.upgrade_attempts() >= 4);
    let _ = conn1.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.applied" && m["revision"] == 2
    });
    let _ = conn1.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["revision"] == 2 && m["state"] == "connected"
    });
    assert_eq!(svc.handle_request(ClientRequest::Status).revision, 2);
}

#[test]
fn real_ws_prior_1_2_server_404_preserves_clean_ui_and_http_fallback() {
    let server = TestWsServer::start_plain();
    server.set_sticky_reject(Some(StatusCode::NOT_FOUND));
    let (svc, api, host, secrets, clock) = build_service_for_url(&server.http_url(), 25);
    svc.start_realtime_with_config(fast_realtime_config());

    let login = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(login.error.is_none());

    wait_until(
        Duration::from_secs(2),
        || server.upgrade_attempts() >= 1,
        "expected WS worker to probe /v1/events once",
    );
    std::thread::sleep(Duration::from_millis(80));

    // Must NOT revoke or surface an error on prior 1.2 servers returning 404.
    assert!(secrets.get_token().unwrap().is_some());
    let conn = svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert!(conn.error.is_none());

    // HTTP sync, reporting, and diagnostics keep working seamlessly.
    api.bump_profile(2, "mode: rule\nproxies:\n  - name: v2\n");
    let synced = svc.handle_request(ClientRequest::Sync);
    assert_eq!(synced.revision, 2);
    assert!(synced.error.is_none());

    host.set_counters(2048, 4096);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let st = svc.handle_request(ClientRequest::Status);
    assert!(st.error.is_none());
    assert!(api.reports_count() >= 1);
}

#[test]
fn real_ws_logout_relogin_and_account_switch_never_stale_send_or_cross_revoke() {
    let server = TestWsServer::start_plain();
    let (svc, _api, host, secrets, clock) = build_service_for_url(&server.http_url(), 26);
    svc.start_realtime_with_config(fast_realtime_config());

    // 1. Alice signs in, connects, and streams active flows under watch.
    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc.handle_request(ClientRequest::Connect);
    let alice_conn = server.wait_for_conn(0, Duration::from_secs(3));
    assert_eq!(
        alice_conn.authorization.as_deref(),
        Some("Bearer tok-1-alice@example.test")
    );
    host.set_flows(
        1,
        vec![FlowRow {
            detail: None,
            id: "alice-flow-1".to_owned(),
            started_at: clock.now_ms(),
            ended_at: 0,
            domain: "alice-secret.example.test".to_owned(),
            rule: "PROXY".to_owned(),
            policy: "PROXY".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 100,
            downloaded: 200,
            count: 1,
            network: Some("tcp".to_owned()),
            status: Some("active".to_owned()),
            latency_ms: Some(10),
        }],
        false,
    );
    alice_conn.send_json(&serde_json::json!({"type": "watch", "enabled": true}));
    let _ = alice_conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "connections"
            && m["flows"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f["domain"] == "alice-secret.example.test"))
    });

    // 2. Alice logs out -> WS closes immediately and receives ZERO frames after logout returns.
    let logged_out = svc.handle_request(ClientRequest::Logout);
    assert!(logged_out.account.is_none());
    alice_conn.wait_closed(Duration::from_secs(2));
    let count_at_logout = alice_conn.text_messages().len();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        alice_conn.text_messages().len(),
        count_at_logout,
        "must never send stale WS frames after logout"
    );

    // 3. Bob signs in -> fresh WS uses Bob's token and NEVER sends Alice's flows.
    let _ = svc.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let bob_conn = server.wait_for_conn(1, Duration::from_secs(3));
    assert_eq!(
        bob_conn.authorization.as_deref(),
        Some("Bearer tok-2-bob@example.test")
    );
    bob_conn.send_json(&serde_json::json!({"type": "watch", "enabled": true}));
    let bob_flows = bob_conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "connections");
    assert_eq!(bob_flows["flows"].as_array().unwrap().len(), 0);
    assert!(
        bob_conn
            .text_messages()
            .iter()
            .all(|m| !m.to_string().contains("alice-secret.example.test"))
    );

    // 4. Direct account switch Bob -> Charlie (without logout) + late session.revoked on Bob's WS
    //    must close Bob's WS and NEVER revoke Charlie's new session.
    let _ = svc.handle_request(ClientRequest::Connect);
    let _ = bob_conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected"
    });
    let charlie_login = svc.handle_request(ClientRequest::Login {
        email: "charlie@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    assert_eq!(charlie_login.account.as_deref(), Some("charlie@example.test"));
    // Attempt late revocation on Bob's old socket.
    bob_conn.send_json(&serde_json::json!({"type": "session.revoked"}));
    bob_conn.wait_closed(Duration::from_secs(2));

    let charlie_conn = server.wait_for_conn(2, Duration::from_secs(3));
    assert_eq!(
        charlie_conn.authorization.as_deref(),
        Some("Bearer tok-3-charlie@example.test")
    );
    let _ = charlie_conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    assert_eq!(
        secrets.get_token().unwrap().as_deref(),
        Some("tok-3-charlie@example.test")
    );
    let st = svc.handle_request(ClientRequest::Status);
    assert_eq!(st.account.as_deref(), Some("charlie@example.test"));
    assert!(st.error.is_none());
}

#[test]
fn real_ws_weak_lifetime_drops_retired_service_and_closes_socket_immediately() {
    let server = TestWsServer::start_plain();
    let (svc, _api, _host, _secrets, _clock) = build_service_for_url(&server.http_url(), 27);
    svc.start_realtime_with_config(fast_realtime_config());

    let _ = svc.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");

    let weak = Arc::downgrade(&svc);
    drop(svc);

    // Worker holds only Weak<DingoService>; dropping the last Arc frees it immediately and exits.
    wait_until(
        Duration::from_secs(2),
        || weak.upgrade().is_none(),
        "retired service must not be kept alive by realtime worker",
    );
    conn.wait_closed(Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// 4. Real local TLS (`wss://127.0.0.1`) certificate validation test
// ---------------------------------------------------------------------------

fn generate_ephemeral_ca_and_server_tls_for_loopback()
-> (CertificateDer<'static>, CertificateDer<'static>, PrivateKeyDer<'static>) {
    let tmp_dir =
        std::env::temp_dir().join(format!("dingo-wss-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_conf = tmp_dir.join("ca.cnf");
    let ca_key = tmp_dir.join("ca-key.pem");
    let ca_cert_pem = tmp_dir.join("ca-cert.pem");
    let ca_cert_der = tmp_dir.join("ca-cert.der");
    let srv_conf = tmp_dir.join("srv.cnf");
    let srv_ext = tmp_dir.join("srv.ext");
    let srv_key_pem = tmp_dir.join("srv-key.pem");
    let srv_key_der = tmp_dir.join("srv-key.der");
    let srv_csr = tmp_dir.join("srv.csr");
    let srv_cert_pem = tmp_dir.join("srv-cert.pem");
    let srv_cert_der = tmp_dir.join("srv-cert.der");

    std::fs::write(
        &ca_conf,
        "[req]\n\
         distinguished_name = dn\n\
         x509_extensions = v3_ca\n\
         prompt = no\n\
         [dn]\n\
         CN = Dingo Test Root CA\n\
         [v3_ca]\n\
         basicConstraints = critical, CA:TRUE\n\
         keyUsage = critical, keyCertSign, cRLSign\n",
    )
    .unwrap();

    std::fs::write(
        &srv_conf,
        "[req]\n\
         distinguished_name = dn\n\
         prompt = no\n\
         [dn]\n\
         CN = localhost\n",
    )
    .unwrap();

    std::fs::write(
        &srv_ext,
        "basicConstraints = critical, CA:FALSE\n\
         keyUsage = critical, digitalSignature, keyEncipherment\n\
         extendedKeyUsage = serverAuth\n\
         subjectAltName = IP:127.0.0.1, DNS:localhost\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl must be available for TLS test");
        assert!(
            out.status.success(),
            "openssl {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // 1. Ephemeral Root CA
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-config",
        ca_conf.to_str().unwrap(),
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert_pem.to_str().unwrap(),
    ]);
    run(&[
        "x509",
        "-in",
        ca_cert_pem.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        ca_cert_der.to_str().unwrap(),
    ]);

    // 2. Ephemeral leaf server cert signed by the Root CA
    run(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-config",
        srv_conf.to_str().unwrap(),
        "-keyout",
        srv_key_pem.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert_pem.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        srv_ext.to_str().unwrap(),
        "-out",
        srv_cert_pem.to_str().unwrap(),
    ]);
    run(&[
        "x509",
        "-in",
        srv_cert_pem.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        srv_cert_der.to_str().unwrap(),
    ]);
    run(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        srv_key_pem.to_str().unwrap(),
        "-outform",
        "DER",
        "-out",
        srv_key_der.to_str().unwrap(),
    ]);

    let ca_der = CertificateDer::from(std::fs::read(&ca_cert_der).unwrap());
    let leaf_der = CertificateDer::from(std::fs::read(&srv_cert_der).unwrap());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        std::fs::read(&srv_key_der).unwrap(),
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    (ca_der, leaf_der, key_der)
}

#[test]
fn real_wss_tls_rejects_untrusted_cert_by_default_and_connects_with_trusted_root() {
    let (ca_der, leaf_der, key_der) = generate_ephemeral_ca_and_server_tls_for_loopback();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], key_der)
            .unwrap(),
    );

    let server = TestWsServer::start_tls(server_tls);

    // Part A: Production platform verifier MUST reject the untrusted wss:// certificate.
    {
        let (svc_untrusted, _api, _host, _secrets, _clock) =
            build_service_for_url(&server.https_url(), 31);
        svc_untrusted.start_realtime_with_config(fast_realtime_config());
        let _ = svc_untrusted.handle_request(ClientRequest::Login {
            email: "alice@example.test".to_owned(),
            password: "pw".to_owned(),
        });
        wait_until(
            Duration::from_secs(3),
            || server.tls_handshake_failures() >= 1,
            "platform TLS verifier must reject untrusted wss:// certificate",
        );
        assert_eq!(
            server.conn_count(),
            0,
            "must never complete WS upgrade or send bearer token over untrusted TLS"
        );
    }

    // Part B: With the ephemeral test CA trusted in rustls ClientConfig, wss:// connects cleanly
    //         and exchanges authenticated heartbeat + config.updated -> config.applied.
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let trusted_client_tls = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let mut cfg = fast_realtime_config();
    cfg.tls_config_override = Some(trusted_client_tls);

    let (svc_trusted, api, _host, _secrets, _clock) =
        build_service_for_url(&server.https_url(), 32);
    svc_trusted.start_realtime_with_config(cfg);

    let _ = svc_trusted.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let _ = svc_trusted.handle_request(ClientRequest::Connect);

    let wss_conn = server.wait_for_conn(0, Duration::from_secs(3));
    assert_eq!(wss_conn.path, "/v1/events");
    assert_eq!(wss_conn.query, None);
    assert_eq!(
        wss_conn.authorization.as_deref(),
        Some("Bearer tok-1-alice@example.test")
    );
    let _ = wss_conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected" && m["revision"] == 1
    });

    api.bump_profile(2, "mode: rule\nproxies:\n  - name: wss-ok\n");
    wss_conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 2}));
    let _ = wss_conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "config.applied" && m["revision"] == 2
    });
    assert_eq!(svc_trusted.handle_request(ClientRequest::Status).revision, 2);
}

#[test]
fn real_ws_sends_device_info_only_on_first_heartbeat_per_connection_and_for_existing_login() {
    let server = TestWsServer::start_plain();
    let signer = TestSigner::from_seed([41; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, Arc::clone(&clock)));
    let host = Arc::new(FakeHostBridge::new());
    let device_id = "11111111-2222-4333-8444-000000000041";
    *api.valid_token.lock().unwrap() = Some("existing-tok-41".to_owned());
    *api.last_device_id.lock().unwrap() = Some(device_id.to_owned());
    // Pre-seed an already-logged-in session (simulates upgrading an existing client without
    // performing a new POST /v1/login).
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: device_id.to_owned(),
        account: Some("upgraded@example.test".to_owned()),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());
    secret_store.set_token("existing-tok-41").unwrap();

    let svc = Arc::new(DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: server.http_url(),
            config_key: pub_key,
        }),
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&host) as Arc<dyn HostBridge>,
        state_store,
        Arc::clone(&secret_store) as Arc<dyn SecretStore>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let mut cfg = fast_realtime_config();
    cfg.device_info_override = Some(Some(DeviceInfo {
        name: Some("  Studio\x00Mac  ".to_owned()),
        model: Some("MacBook Pro".to_owned()),
        model_id: Some("Mac15,7".to_owned()),
        os: Some("macOS".to_owned()),
        os_version: Some("15.3.1".to_owned()),
        arch: Some("arm64".to_owned()),
        app_version: None,
    }));
    svc.start_realtime_with_config(cfg);

    let expected_info = serde_json::json!({
        "name": "StudioMac",
        "model": "MacBook Pro",
        "modelId": "Mac15,7",
        "os": "macOS",
        "osVersion": "15.3.1",
        "arch": "arm64",
    });

    // Connection 0: initial heartbeat carries deviceInfo; subsequent heartbeats omit it.
    let conn0 = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn0.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    wait_until(
        Duration::from_secs(2),
        || {
            conn0
                .text_messages()
                .iter()
                .filter(|m| m["type"] == "heartbeat")
                .count()
                >= 2
        },
        "expected at least 2 heartbeats on initial connection",
    );
    let hbs0: Vec<Value> = conn0
        .text_messages()
        .into_iter()
        .filter(|m| m["type"] == "heartbeat")
        .collect();
    assert_eq!(hbs0[0]["deviceInfo"], expected_info);
    assert!(
        hbs0[1..].iter().all(|m| m.get("deviceInfo").is_none()),
        "subsequent heartbeats on conn0 must omit deviceInfo: {hbs0:?}"
    );

    // Drop connection 0 and verify reconnect sends deviceInfo on its first heartbeat only.
    conn0.close();
    let conn1 = server.wait_for_conn(1, Duration::from_secs(3));
    let _ = conn1.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    wait_until(
        Duration::from_secs(2),
        || {
            conn1
                .text_messages()
                .iter()
                .filter(|m| m["type"] == "heartbeat")
                .count()
                >= 2
        },
        "expected at least 2 heartbeats on reconnected connection",
    );
    let hbs1: Vec<Value> = conn1
        .text_messages()
        .into_iter()
        .filter(|m| m["type"] == "heartbeat")
        .collect();
    assert_eq!(hbs1[0]["deviceInfo"], expected_info);
    assert!(
        hbs1[1..].iter().all(|m| m.get("deviceInfo").is_none()),
        "subsequent heartbeats on conn1 must omit deviceInfo: {hbs1:?}"
    );
    assert_eq!(
        api.login_seq.load(Ordering::SeqCst),
        0,
        "existing-login startup must not invoke POST /v1/login"
    );
    drop(svc);

    // When deviceInfo is None, even the initial heartbeat omits the key.
    let server_none = TestWsServer::start_plain();
    let (svc_none, _api2, _host2, _secrets2, _clock2) =
        build_service_for_url(&server_none.http_url(), 42);
    let mut cfg_none = fast_realtime_config();
    cfg_none.device_info_override = Some(None);
    svc_none.start_realtime_with_config(cfg_none);
    let _ = svc_none.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "pw".to_owned(),
    });
    let conn_none = server_none.wait_for_conn(0, Duration::from_secs(3));
    let hb_none = conn_none.wait_for_text(Duration::from_secs(2), |m| m["type"] == "heartbeat");
    assert!(hb_none.get("deviceInfo").is_none());
}

#[test]
fn real_ws_runtime_logs_are_sent_only_after_logs_config_and_carry_no_error_text() {
    let server = TestWsServer::start_plain();
    let (svc, api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 41);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let _ = svc.handle_request(ClientRequest::Connect);
    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["logs"] == true
    });

    api.bump_profile(2, "mode: rule\n");
    host.set_fail_next_reload("password=hunter2 at secret-node");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 2}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "config.failed");
    settle();
    // An older server never sends `logs.config`, so it never sees a `logs` message.
    assert!(!conn.text_messages().iter().any(|m| m["type"] == "logs"));

    conn.send_json(&serde_json::json!({"type": "logs.config", "debugMs": 0}));
    let logs = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "logs");
    let entries = logs["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["module"] == "config"
        && e["code"] == "apply_failed"
        && e["level"] == "error"));
    assert!(entries.iter().all(|e| e["level"] != "debug"));
    let text = logs.to_string();
    assert!(!text.contains("hunter2") && !text.contains("secret-node"));
}

#[test]
fn real_ws_logs_and_probe_negotiate_independently_on_one_socket() {
    let server = TestWsServer::start_plain();
    let (svc, api, host, _secrets, _clock) = build_service_for_url(&server.http_url(), 43);
    svc.start_realtime_with_config(fast_realtime_config());
    login(&svc, "alice@example.test");
    let _ = svc.handle_request(ClientRequest::Connect);
    let conn = server.wait_for_conn(0, Duration::from_secs(3));
    let hb = conn.wait_for_text(Duration::from_secs(2), |m| {
        m["type"] == "heartbeat" && m["state"] == "connected"
    });
    assert_eq!(hb["logs"], true);
    assert_eq!(hb["capabilities"], serde_json::json!(["probe"]));

    let probe = |id: &str| {
        conn.send_json(&serde_json::json!(
            {"type": "probe", "id": id, "revision": 1, "kind": "node", "node": "SG-01"}
        ));
        let reply = conn.wait_for_text(Duration::from_secs(2), |m| m["id"] == id);
        assert_eq!(reply["results"][0]["latencyMs"], 42, "{reply}");
    };
    probe("before-logs");

    api.bump_profile(2, "mode: rule\n");
    host.set_fail_next_reload("password=hunter2 at secret-node");
    conn.send_json(&serde_json::json!({"type": "config.updated", "revision": 2}));
    let _ = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "config.failed");
    settle();
    assert!(!conn.text_messages().iter().any(|m| m["type"] == "logs"));

    conn.send_json(&serde_json::json!({"type": "logs.config", "debugMs": 0}));
    let logs = conn.wait_for_text(Duration::from_secs(2), |m| m["type"] == "logs");
    assert!(!logs.to_string().contains("hunter2"));
    probe("after-logs");
}
