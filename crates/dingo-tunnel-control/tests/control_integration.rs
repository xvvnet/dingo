use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use dingo_core::probe::{ProbeKind, ProbeRequest, ProbeRow};
use dingo_core::api::{ApiError, ControlApi};
use dingo_core::config::{OperatorConfig, OperatorConfigState, build_signing_message};
use dingo_core::coordination::{SharedCoordinationStore, WS_LEASE_TTL_MS};
use dingo_core::host::HostBridge;
use dingo_core::service::realtime::RealtimeConfig;
use dingo_core::service::{Clock, DingoService, ServicePlatformPolicy};
use dingo_core::storage::{
    FileOperatorOverrideStore, FileStateStore, KeychainBackend, OperatorOverrideStore,
    PersistedOperatorOverride, ResourceSourceStore, SecretStore, SharedKeychainSecretStore, StateStore, StorageScope,
};
use dingo_core::types::{
    ClientRequest, ConfigApiResponse, DeviceInfo, DiagnosticConnection, EngineResourceSource,
    HostRequest, HostResourceSource, HostResponse, LoginApiResponse, TrafficReport, TunnelState, VerifiedConfig,
};
use dingo_tunnel_control::engine::{
    ControlTiming, EngineStats, REASON_EXPIRED, REASON_LOGGED_OUT_OR_SWITCHED, REASON_REVOKED,
    SecretStoreFactory, TunnelControlConfigInput, TunnelControlEngine, TunnelProviderAdapter,
};
use dingo_tunnel_control::{
    DingoTunnelControlCallbacks, DingoTunnelControlConfig, DingoTunnelEngineStats,
    dingo_tunnel_control_create, dingo_tunnel_control_destroy,
    dingo_tunnel_control_free_start_config, dingo_tunnel_control_free_string,
    dingo_tunnel_control_notify_wake, dingo_tunnel_control_prepare_start_config,
    dingo_tunnel_control_start, dingo_tunnel_control_status, dingo_tunnel_control_stop,
    dingo_tunnel_control_sync_now, dingo_tunnel_control_sync_now_with_context,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("dingo-tctl-it-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_keypair(seed: u8) -> (SigningKey, [u8; 32], String) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let pub_bytes = signing.verifying_key().to_bytes();
    let b64 = STANDARD.encode(pub_bytes);
    (signing, pub_bytes, b64)
}

fn sign_config(
    signing: &SigningKey,
    device_id: &str,
    revision: u64,
    expires_at: u64,
    yaml: &str,
) -> ConfigApiResponse {
    let msg = build_signing_message(device_id, revision, expires_at, yaml);
    let sig = signing.sign(msg.as_bytes());
    ConfigApiResponse {
        revision,
        expires_at: expires_at as i64,
        device_id: device_id.to_owned(),
        yaml: yaml.to_owned(),
        signature: STANDARD.encode(sig.to_bytes()),
    }
}

fn to_verified(resp: &ConfigApiResponse) -> VerifiedConfig {
    VerifiedConfig {
        revision: resp.revision,
        expires_at: resp.expires_at as u64,
        device_id: resp.device_id.clone(),
        yaml: resp.yaml.clone(),
        signature: resp.signature.clone(),
    }
}

type KeychainMap = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

#[derive(Default, Clone)]
struct SharedMemoryKeychain {
    items: KeychainMap,
}

impl KeychainBackend for SharedMemoryKeychain {
    fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .get(&(service.to_owned(), account.to_owned()))
            .cloned())
    }

    fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        self.items
            .lock()
            .unwrap()
            .insert((service.to_owned(), account.to_owned()), value.to_vec());
        Ok(())
    }

    fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
        self.items
            .lock()
            .unwrap()
            .remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

struct SharedKeychainFactory {
    backend: SharedMemoryKeychain,
}

impl SecretStoreFactory for SharedKeychainFactory {
    fn open(&self, scope: &StorageScope) -> Arc<dyn SecretStore> {
        Arc::new(SharedKeychainSecretStore::new(
            scope.clone(),
            self.backend.clone(),
        ))
    }
}

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn advance_ms(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct FakeProvider {
    stats: Mutex<EngineStats>,
    sample: Mutex<Option<HostResponse>>,
    on_sample: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    reloads: Mutex<Vec<(String, u64, u64)>>,
    fail_reload_for_rev: Mutex<Option<u64>>,
    renewals: Mutex<Vec<(u64, u64)>>,
    terminations: Mutex<Vec<(u32, String)>>,
    resource_sources: Mutex<Vec<HostResourceSource>>,
    /// A provider without the `control_probe` callback.
    no_probe: bool,
    health_reads: AtomicUsize,
    /// Keeps a health read from returning, as a slow host would.
    hold_health: AtomicBool,
}

impl Default for FakeProvider {
    fn default() -> Self {
        Self {
            resource_sources: Mutex::new(Vec::new()),
            sample: Mutex::new(None),
            on_sample: Mutex::new(None),
            stats: Mutex::new(EngineStats {
                state: TunnelState::Connected,
                uploaded: 0,
                downloaded: 0,
                connected_at_ms: 1_700_000_000_000,
                revision: 1,
                active_tcp: 1,
                session_epoch: 0,
            }),
            reloads: Mutex::new(Vec::new()),
            fail_reload_for_rev: Mutex::new(None),
            renewals: Mutex::new(Vec::new()),
            terminations: Mutex::new(Vec::new()),
            no_probe: false,
            health_reads: AtomicUsize::new(0),
            hold_health: AtomicBool::new(false),
        }
    }
}

impl FakeProvider {
    fn set_stats(&self, s: EngineStats) {
        *self.stats.lock().unwrap() = s;
    }

    fn terminations(&self) -> Vec<(u32, String)> {
        self.terminations.lock().unwrap().clone()
    }

    fn reloads(&self) -> Vec<(String, u64, u64)> {
        self.reloads.lock().unwrap().clone()
    }

    fn renewals(&self) -> Vec<(u64, u64)> {
        self.renewals.lock().unwrap().clone()
    }
}

fn diagnostic_page() -> HostResponse {
    serde_json::from_value(json!({
            "state":"connected",
            "connections":[
                {"id":Uuid::new_v4().to_string(),"domain":"sample.example.org","startedAt":1,
                 "endedAt":2,"uploaded":12,"downloaded":13,"network":"udp"},
                {"id":Uuid::new_v4().to_string(),"domain":"active.example.org","startedAt":1,
                 "endedAt":0,"uploaded":22,"downloaded":23}
            ]
        }))
        .unwrap()
}

impl TunnelProviderAdapter for FakeProvider {
    fn supports_probe(&self) -> bool {
        !self.no_probe
    }

    fn probe(&self, epoch: u64, request: &ProbeRequest) -> Result<Vec<ProbeRow>, &'static str> {
        assert!(epoch > 0);
        if request.kind == ProbeKind::Health {
            self.health_reads.fetch_add(1, Ordering::SeqCst);
            wait_until(Duration::from_secs(10), || {
                !self.hold_health.load(Ordering::SeqCst)
            });
            return Ok(vec![ProbeRow {
                node: Some("HK 1".to_owned()),
                reason: Some("marked_down".to_owned()),
                ..ProbeRow::default()
            }]);
        }
        Ok(vec![ProbeRow {
            node: request.node.clone(),
            ok: true,
            latency_ms: Some(42),
            ..ProbeRow::default()
        }])
    }

    fn set_resource_source(&self, source: &HostResourceSource) -> Result<(), String> {
        self.resource_sources.lock().unwrap().push(source.clone());
        Ok(())
    }

    fn control_snapshot(&self, epoch: u64, live: bool) -> Option<HostResponse> {
        assert!(epoch > 0);
        if !live {
            let sample = self.sample.lock().unwrap().take()?;
            if let Some(hook) = self.on_sample.lock().unwrap().take() {
                hook();
            }
            return Some(sample);
        }
        serde_json::from_value(json!({
            "state": "connected", "partial": true,
            "flows": [
                {"id":"live","domain":"live.example.org","endedAt":0},
                {"id":"closed","domain":"closed.example.org","endedAt":999}
            ]
        }))
        .ok()
    }

    fn get_stats(&self) -> Option<EngineStats> {
        Some(*self.stats.lock().unwrap())
    }

    fn reload_config(
        &self,
        yaml: &str,
        revision: u64,
        expires_at_secs: u64,
    ) -> Result<(), String> {
        if *self.fail_reload_for_rev.lock().unwrap() == Some(revision) {
            return Err(format!("Simulated reload failure for rev {revision}"));
        }
        self.reloads
            .lock()
            .unwrap()
            .push((yaml.to_owned(), revision, expires_at_secs));
        self.stats.lock().unwrap().revision = revision;
        Ok(())
    }

    fn renew_expiry(&self, revision: u64, expires_at_secs: u64) -> bool {
        self.renewals
            .lock()
            .unwrap()
            .push((revision, expires_at_secs));
        true
    }

    fn terminate_tunnel(&self, reason_code: u32, reason: &str) {
        self.terminations
            .lock()
            .unwrap()
            .push((reason_code, reason.to_owned()));
    }
}

struct MockApi {
    on_fetch: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    config_queue: Mutex<VecDeque<Result<ConfigApiResponse, ApiError>>>,
    default_config: Mutex<Result<ConfigApiResponse, ApiError>>,
    reports: Mutex<Vec<TrafficReport>>,
    uploads: Mutex<Vec<(String, String, Vec<DiagnosticConnection>)>>,
    report_err: Mutex<Option<ApiError>>,
    login_token: String,
    login_account: String,
}

impl MockApi {
    fn new(default_cfg: Result<ConfigApiResponse, ApiError>) -> Self {
        Self {
            on_fetch: Mutex::new(None),
            config_queue: Mutex::new(VecDeque::new()),
            default_config: Mutex::new(default_cfg),
            reports: Mutex::new(Vec::new()),
            uploads: Mutex::new(Vec::new()),
            report_err: Mutex::new(None),
            login_token: "tok-shared".to_owned(),
            login_account: "ios@example.com".to_owned(),
        }
    }

    fn push_config(&self, res: Result<ConfigApiResponse, ApiError>) {
        self.config_queue.lock().unwrap().push_back(res);
    }

    fn set_default_config(&self, res: Result<ConfigApiResponse, ApiError>) {
        *self.default_config.lock().unwrap() = res;
    }

    fn reports(&self) -> Vec<TrafficReport> {
        self.reports.lock().unwrap().clone()
    }
}

fn clone_config_resp(r: &ConfigApiResponse) -> ConfigApiResponse {
    ConfigApiResponse {
        revision: r.revision,
        expires_at: r.expires_at,
        device_id: r.device_id.clone(),
        yaml: r.yaml.clone(),
        signature: r.signature.clone(),
    }
}

fn clone_config_res(r: &Result<ConfigApiResponse, ApiError>) -> Result<ConfigApiResponse, ApiError> {
    match r {
        Ok(c) => Ok(clone_config_resp(c)),
        Err(e) => Err(e.clone()),
    }
}

impl ControlApi for MockApi {
    fn login(
        &self,
        _api_url: &str,
        _email: &str,
        _password: &str,
        _device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        Ok(LoginApiResponse {
            token: self.login_token.clone(),
            account: self.login_account.clone(),
        })
    }

    fn get_config(&self, _api_url: &str, _token: &str) -> Result<ConfigApiResponse, ApiError> {
        if let Some(hook) = self.on_fetch.lock().unwrap().take() {
            hook();
        }
        if let Some(next) = self.config_queue.lock().unwrap().pop_front() {
            return next;
        }
        clone_config_res(&self.default_config.lock().unwrap())
    }

    fn post_report(
        &self,
        _api_url: &str,
        _token: &str,
        report: &TrafficReport,
    ) -> Result<(), ApiError> {
        if let Some(err) = self.report_err.lock().unwrap().clone() {
            return Err(err);
        }
        self.reports.lock().unwrap().push(report.clone());
        Ok(())
    }

    fn post_diagnostics(
        &self,
        _api_url: &str,
        _token: &str,
        _connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        self.uploads.lock().unwrap().push((
            _api_url.to_owned(),
            _token.to_owned(),
            _connections.to_vec(),
        ));
        Ok(())
    }

    fn logout(&self, _api_url: &str, _token: &str) -> Result<(), ApiError> {
        Ok(())
    }
}

struct TestWsServer {
    api_url: String,
    received: Arc<Mutex<Vec<Value>>>,
    auth_headers: Arc<Mutex<Vec<String>>>,
    active_conns: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    total_conns: Arc<AtomicUsize>,
    push_tx: mpsc::UnboundedSender<String>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestWsServer {
    fn start(reject_401: bool) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let auth_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let total_conns = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (push_tx, mut push_rx) = mpsc::unbounded_channel::<String>();

        let rec_c = Arc::clone(&received);
        let auth_c = Arc::clone(&auth_headers);
        let active_c = Arc::clone(&active_conns);
        let max_c = Arc::clone(&max_concurrent);
        let total_c = Arc::clone(&total_conns);
        let stop_c = Arc::clone(&shutdown);

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let clients: Arc<Mutex<Vec<mpsc::UnboundedSender<String>>>> =
                    Arc::new(Mutex::new(Vec::new()));
                let clients_b = Arc::clone(&clients);
                tokio::spawn(async move {
                    while let Some(msg) = push_rx.recv().await {
                        let mut guard = clients_b.lock().unwrap();
                        guard.retain(|tx| tx.send(msg.clone()).is_ok());
                    }
                });

                while !stop_c.load(Ordering::Acquire) {
                    let accept =
                        tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept else {
                        continue;
                    };

                    let rec = Arc::clone(&rec_c);
                    let auths = Arc::clone(&auth_c);
                    let active = Arc::clone(&active_c);
                    let max = Arc::clone(&max_c);
                    let total = Arc::clone(&total_c);
                    let clients = Arc::clone(&clients);

                    tokio::spawn(async move {
                        let mut seen_auth = None::<String>;
                        let callback = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                                        resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                            if let Some(h) = req.headers().get("authorization")
                                && let Ok(s) = h.to_str()
                            {
                                seen_auth = Some(s.to_owned());
                            }
                            if reject_401 {
                                let err = tokio_tungstenite::tungstenite::http::Response::builder()
                                    .status(401)
                                    .body(Some("revoked".to_owned()))
                                    .unwrap();
                                return Err(err);
                            }
                            Ok(resp)
                        };

                        let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, callback).await
                        else {
                            if let Some(a) = seen_auth {
                                auths.lock().unwrap().push(a);
                            }
                            return;
                        };
                        if let Some(a) = seen_auth {
                            auths.lock().unwrap().push(a);
                        }

                        total.fetch_add(1, Ordering::SeqCst);
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max.fetch_max(cur, Ordering::SeqCst);

                        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                        clients.lock().unwrap().push(tx);

                        loop {
                            tokio::select! {
                                Some(out) = rx.recv() => {
                                    if ws.send(Message::Text(out.into())).await.is_err() {
                                        break;
                                    }
                                }
                                incoming = ws.next() => {
                                    match incoming {
                                        Some(Ok(Message::Text(txt))) => {
                                            if let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) {
                                                rec.lock().unwrap().push(v);
                                            }
                                        }
                                        Some(Ok(Message::Ping(p))) => {
                                            let _ = ws.send(Message::Pong(p)).await;
                                        }
                                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                                        _ => {}
                                    }
                                }
                            }
                        }

                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });
        });

        Self {
            api_url: format!("http://127.0.0.1:{port}"),
            received,
            auth_headers,
            active_conns,
            max_concurrent,
            total_conns,
            push_tx,
            shutdown,
            handle: Some(handle),
        }
    }

    fn push(&self, event: Value) {
        let _ = self.push_tx.send(event.to_string());
    }

    fn received(&self) -> Vec<Value> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for TestWsServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn fast_timing() -> ControlTiming {
    ControlTiming {
        realtime: RealtimeConfig {
            heartbeat_interval: Duration::from_millis(80),
            watch_interval: Duration::from_millis(40),
            ping_interval: Duration::from_secs(10),
            pong_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            backoff_initial: Duration::from_millis(40),
            backoff_max: Duration::from_millis(150),
            legacy_backoff: Duration::from_millis(150),
            stable_reset_duration: Duration::from_millis(200),
            tls_config_override: None,
            device_info_override: Some(Some(DeviceInfo {
                name: None,
                model: Some("iPad".to_owned()),
                model_id: None,
                os: Some("iOS".to_owned()),
                os_version: Some("18.2".to_owned()),
                arch: Some("arm64".to_owned()),
                app_version: Some("1.6.1".to_owned()),
            })),
        },
        lease_heartbeat_interval: Duration::from_millis(80),
        monitor_interval: Duration::from_millis(40),
        sync_interval: Duration::from_secs(300),
        sync_retry_backoff: Duration::from_millis(40),
        report_interval: Duration::from_millis(50),
        report_flush_retry: Duration::from_millis(40),
        stop_timeout: Duration::from_millis(1_500),
        shutdown_flush_timeout: Duration::from_millis(500),
    }
}

struct SeededEnv {
    _dir: TempDir,
    data_dir: PathBuf,
    signing: SigningKey,
    op_cfg: OperatorConfig,
    state_store: Arc<FileStateStore>,
    keychain: SharedMemoryKeychain,
    secret_store: Arc<dyn SecretStore>,
    coord: SharedCoordinationStore,
    device_id: String,
}

fn seed_shared_ios_session(
    prefix: &str,
    api_url: &str,
    seed: u8,
    now_ms: u64,
    cached_rev: Option<(u64, u64, &str)>,
) -> SeededEnv {
    let dir = TempDir::new(prefix);
    let data_dir = dir.0.join("dingo");
    fs::create_dir_all(&data_dir).unwrap();

    let (signing, pub_bytes, key_b64) = test_keypair(seed);
    let op_cfg = OperatorConfig {
        api_url: api_url.to_owned(),
        config_key: pub_bytes,
    };
    let op_state = OperatorConfigState::Configured(op_cfg.clone());
    let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);

    let override_store = FileOperatorOverrideStore::new(data_dir.clone(), "net.xvv.dingo.ios");
    override_store
        .save(&PersistedOperatorOverride::new(api_url, &key_b64))
        .unwrap();

    let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
    let mut persisted = state_store.load().unwrap();
    persisted.account = Some("ios@example.com".to_owned());
    persisted.reporting = true;
    persisted.diagnostics_auto = false;
    let device_id = persisted.device_id.clone();

    let keychain = SharedMemoryKeychain::default();
    let secret_store: Arc<dyn SecretStore> =
        Arc::new(SharedKeychainSecretStore::new(scope.clone(), keychain.clone()));
    secret_store.set_token("tok-shared").unwrap();

    if let Some((rev, exp, yaml)) = cached_rev {
        let signed = sign_config(&signing, &device_id, rev, exp, yaml);
        secret_store.set_config(&to_verified(&signed)).unwrap();
        persisted.min_revision = rev;
    }
    state_store.save(&persisted).unwrap();

    let coord = SharedCoordinationStore::new(&data_dir);
    coord
        .publish_session_epoch(
            &op_cfg.scope_fingerprint(),
            Some("ios@example.com"),
            true,
            false,
            now_ms,
        )
        .unwrap();

    SeededEnv {
        _dir: dir,
        data_dir,
        signing,
        op_cfg,
        state_store,
        keychain,
        secret_store,
        coord,
        device_id,
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[test]
fn prepare_start_config_handles_fresh_offline_expired_tampered_and_revoked() {
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "prep",
        "https://vpn.example",
        41,
        now_ms,
        Some((1, now_secs + 3600, "port: 7890\n")),
    );
    let rev2 = sign_config(&env.signing, &env.device_id, 2, now_secs + 7200, "port: 7892\n");
    let api = Arc::new(MockApi::new(Ok(clone_config_resp(&rev2))));
    let clock = Arc::new(FakeClock::new(now_ms));
    let provider = Arc::new(FakeProvider::default());

    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(), // verifies `.tunnel` normalization!
            default_server_url: None,
            default_server_key: None,
            product_version: Some("1.6.1".to_owned()),
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );

    // 1. Fresh Settings/On-Demand fetch (force_refresh=true) upgrades to rev 2 and saves to Keychain.
    let cfg = eng.prepare_start_config(true).unwrap();
    assert_eq!(cfg.revision, 2);
    assert_eq!(cfg.yaml, "port: 7892\n");
    assert_eq!(env.secret_store.get_config().unwrap().unwrap().revision, 2);
    assert_eq!(env.state_store.load().unwrap().min_revision, 2);

    let epoch = env.coord.read_session_epoch().unwrap().epoch;
    let stale = eng.sync_now_with_context(10, epoch + 1);
    assert_eq!(stale.request_id, 10);
    assert_eq!(stale.session_epoch, epoch);
    assert_eq!(
        stale.error_kind,
        Some(dingo_core::types::ControlErrorKind::StaleSession)
    );
    let synced = eng.sync_now_with_context(11, epoch);
    assert_eq!(synced.request_id, 11);
    assert_eq!(synced.session_epoch, epoch);
    assert_eq!(synced.revision, 2);
    assert_eq!(synced.expires_at, Some(now_secs + 7200));

    provider.set_stats(EngineStats {
        session_epoch: epoch + 1,
        downloaded: 65536,
        ..EngineStats::default()
    });
    let wrong_epoch = eng.status(12);
    assert_eq!(
        wrong_epoch.error_kind,
        Some(dingo_core::types::ControlErrorKind::StaleSession)
    );
    assert_eq!(wrong_epoch.session_epoch, epoch);
    assert_eq!(wrong_epoch.downloaded, 0);

    // 2. Offline fallback re-verifies valid cached rev 2 config when server is unreachable.
    api.set_default_config(Err(ApiError::Network("offline".to_owned())));
    let offline_cfg = eng.prepare_start_config(true).unwrap();
    assert_eq!(offline_cfg.revision, 2);

    // 3. Anti-rollback rejection when server tries to serve stale rev 1.
    let stale_rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 9000, "port: 1\n");
    api.set_default_config(Ok(stale_rev1));
    assert!(eng.prepare_start_config(true).is_err());

    // 4. Tampered Keychain cache rejected offline.
    let mut tampered = offline_cfg.clone();
    tampered.yaml = "port: 9999\n".to_owned();
    env.secret_store.set_config(&tampered).unwrap();
    api.set_default_config(Err(ApiError::Network("offline".to_owned())));
    assert!(eng.prepare_start_config(true).is_err());

    // 5. Expired Keychain cache rejected offline.
    let expired = sign_config(&env.signing, &env.device_id, 3, now_secs - 10, "port: 7893\n");
    env.secret_store.set_config(&to_verified(&expired)).unwrap();
    assert!(eng.prepare_start_config(true).is_err());

    // 6. HTTP 401 wipes shared Keychain & publishes revoked SessionEpoch!
    api.set_default_config(Err(ApiError::Unauthorized("revoked".to_owned())));
    assert!(eng.prepare_start_config(true).is_err());
    assert_eq!(env.secret_store.get_token().unwrap(), None);
    assert_eq!(env.secret_store.get_config().unwrap(), None);
    let ep = env.coord.read_session_epoch().unwrap();
    assert!(!ep.signed_in);
    assert!(ep.revoked);
}

#[test]
fn session_change_during_fetch_discards_late_success_and_unauthorized() {
    let now = 1_700_000_000u64;
    let env = seed_shared_ios_session(
        "late",
        "https://vpn.example",
        42,
        now * 1000,
        Some((1, now + 3600, "port: 7890\n")),
    );
    let revision = sign_config(&env.signing, &env.device_id, 2, now + 7200, "port: 7892\n");
    let api = Arc::new(MockApi::new(Ok(revision)));
    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: None,
        },
        Arc::new(FakeProvider::default()),
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::new(FakeClock::new(now * 1000)),
        fast_timing(),
    );
    let original_token = env.secret_store.get_token().unwrap();
    for id in [51, 52] {
        let coord = env.coord.clone();
        let ep = coord.read_session_epoch().unwrap();
        let expected = ep.epoch;
        *api.on_fetch.lock().unwrap() = Some(Box::new(move || {
            coord
                .publish_session_epoch(
                    &ep.scope_fingerprint,
                    ep.account.as_deref(),
                    true,
                    false,
                    now * 1000 + id,
                )
                .unwrap();
        }));
        let result = eng.sync_now_with_context(id, expected);
        assert_eq!(result.request_id, id);
        assert_eq!(result.session_epoch, expected + 1);
        assert_eq!(
            result.error_kind,
            Some(dingo_core::types::ControlErrorKind::StaleSession)
        );
        assert_eq!(env.secret_store.get_config().unwrap().unwrap().revision, 1);
        assert_eq!(env.secret_store.get_token().unwrap(), original_token);
        assert_eq!(env.state_store.load().unwrap().min_revision, 1);
        api.set_default_config(Err(ApiError::Unauthorized("old login".to_owned())));
    }
}

#[test]
fn ws_config_update_reload_failure_managed_watch_and_revocation_terminate() {
    let ws = TestWsServer::start(false);
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "ws-lifecycle",
        &ws.api_url,
        52,
        now_ms,
        Some((1, now_secs + 3600, "port: 7890\n")),
    );

    let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
    let rev2 = sign_config(&env.signing, &env.device_id, 2, now_secs + 7200, "port: 7892\n");
    let rev3 = sign_config(&env.signing, &env.device_id, 3, now_secs + 9000, "port: 7893\n");
    let api = Arc::new(MockApi::new(Ok(clone_config_resp(&rev1))));
    let clock = Arc::new(FakeClock::new(now_ms));
    let provider = Arc::new(FakeProvider::default());
    *provider.fail_reload_for_rev.lock().unwrap() = Some(3);

    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: Some("1.6.1".to_owned()),
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );

    eng.start(1, now_secs + 3600).unwrap();

    // 1. WS connects with Bearer auth, acquires App Group WsLease, sends privacy-minimal heartbeat.
    assert!(wait_until(Duration::from_secs(2), || {
        ws.received()
            .iter()
            .any(|m| m.get("type").and_then(Value::as_str) == Some("heartbeat"))
    }));
    assert!(env.coord.is_extension_ws_active(now_ms, WS_LEASE_TTL_MS));
    assert_eq!(
        ws.auth_headers.lock().unwrap().first().map(String::as_str),
        Some("Bearer tok-shared")
    );
    let first_hb = ws
        .received()
        .into_iter()
        .find(|m| m["type"] == "heartbeat")
        .unwrap();
    assert_eq!(first_hb["deviceInfo"]["os"], "iOS");
    assert!(first_hb["deviceInfo"].get("name").is_none());
    assert_eq!(first_hb["deviceInfo"]["model"], "iPad");
    assert!(first_hb["deviceInfo"].get("modelId").is_none());

    assert!(env.state_store.load().unwrap().diagnostics_auto);
    *provider.sample.lock().unwrap() = Some(diagnostic_page());
    assert!(wait_until(Duration::from_secs(2), || !api
        .uploads
        .lock()
        .unwrap()
        .is_empty()));
    assert!(!ws.received().iter().any(|m| m["type"] == "connections"));
    ws.push(json!({"type": "watch", "enabled": true}));
    let frames = || {
        ws.received()
            .into_iter()
            .filter(|m| m["type"] == "connections")
            .collect::<Vec<_>>()
    };
    assert!(wait_until(Duration::from_secs(2), || frames().len() >= 2));
    assert!(frames().iter().all(|m| m["partial"] == true
        && m["flows"].as_array().unwrap().len() == 1
        && m["flows"][0]["id"] == "live"));
    ws.push(json!({"type": "watch", "enabled": false}));

    // 3. Server pushes config.updated rev 2 -> reloads engine, updates Keychain, emits config.applied.
    api.set_default_config(Ok(clone_config_resp(&rev2)));
    ws.push(json!({"type": "config.updated", "revision": 2}));
    assert!(wait_until(Duration::from_secs(2), || {
        ws.received()
            .iter()
            .any(|m| m["type"] == "config.applied" && m["revision"] == 2)
    }));
    assert_eq!(provider.reloads().len(), 1);
    assert_eq!(provider.reloads()[0].1, 2);
    assert_eq!(env.secret_store.get_config().unwrap().unwrap().revision, 2);

    // config.applied is a barrier after watch=false on the same socket.
    let count = frames().len();
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(frames().len(), count);
    {
        let uploads = api.uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        let (url, token, samples) = &uploads[0];
        assert_eq!(url, &ws.api_url);
        assert_eq!(token, "tok-shared");
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].domain, "sample.example.org");
    }

    // 4. Server pushes config.updated rev 3 where reload fails -> preserves rev 2, emits config.failed.
    api.set_default_config(Ok(clone_config_resp(&rev3)));
    ws.push(json!({"type": "config.updated", "revision": 3}));
    assert!(wait_until(Duration::from_secs(2), || {
        ws.received()
            .iter()
            .any(|m| m["type"] == "config.failed" && m["revision"] == 3)
    }));
    assert_eq!(
        env.secret_store.get_config().unwrap().unwrap().revision,
        2,
        "failed reload must preserve prior verified config"
    );

    // 5. Server pushes session.revoked -> wipes Keychain, publishes revoked epoch, terminates ONCE with reason 1.
    ws.push(json!({"type": "session.revoked"}));
    assert!(wait_until(Duration::from_secs(2), || {
        !provider.terminations().is_empty()
    }));
    let terms = provider.terminations();
    assert_eq!(terms.len(), 1);
    assert_eq!(terms[0].0, REASON_REVOKED);
    assert_eq!(env.secret_store.get_token().unwrap(), None);
    assert_eq!(env.secret_store.get_config().unwrap(), None);
    let ep = env.coord.read_session_epoch().unwrap();
    assert!(!ep.signed_in && ep.revoked);
    assert!(!env.coord.is_extension_ws_active(now_ms, WS_LEASE_TTL_MS));

    eng.stop();
}

#[test]
fn logs_and_probe_negotiate_independently_with_and_without_a_probe_callback() {
    for no_probe in [false, true] {
        let ws = TestWsServer::start(false);
        let now_secs = 1_700_000_000u64;
        let now_ms = now_secs * 1000;
        let env = seed_shared_ios_session(
            "logs-probe",
            &ws.api_url,
            57,
            now_ms,
            Some((1, now_secs + 3600, "port: 7890\n")),
        );
        let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
        let rev2 = sign_config(&env.signing, &env.device_id, 2, now_secs + 7200, "port: 7892\n");
        let api = Arc::new(MockApi::new(Ok(rev1)));
        let provider = Arc::new(FakeProvider {
            no_probe,
            hold_health: AtomicBool::new(true),
            ..FakeProvider::default()
        });
        let clock = Arc::new(FakeClock::new(now_ms));
        *provider.fail_reload_for_rev.lock().unwrap() = Some(2);
        let eng = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: env.data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: Some("1.6.1".to_owned()),
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: env.keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            fast_timing(),
        );
        eng.start(1, now_secs + 3600).unwrap();

        let find = |pred: &dyn Fn(&Value) -> bool| ws.received().into_iter().find(|m| pred(m));
        let wait_for = |pred: &dyn Fn(&Value) -> bool| {
            assert!(wait_until(Duration::from_secs(2), || find(pred).is_some()), "{no_probe}");
            find(pred).unwrap()
        };
        let probe = |id: &str| {
            ws.push(json!({"type":"probe", "id":id, "revision":1, "kind":"dns"}));
            let reply = wait_for(&|m| m["id"] == id);
            if no_probe {
                assert_eq!(reply["error"], "unsupported");
            } else {
                assert_eq!(reply["results"][0]["latencyMs"], 42);
            }
        };

        let hb = wait_for(&|m| m["type"] == "heartbeat");
        assert_eq!(hb["logs"], true);
        assert_eq!(
            hb.get("capabilities"),
            (!no_probe).then(|| json!(["probe"])).as_ref()
        );
        probe("before-logs");

        api.set_default_config(Ok(rev2));
        ws.push(json!({"type":"config.updated", "revision":2}));
        wait_for(&|m| m["type"] == "config.failed");
        std::thread::sleep(Duration::from_millis(120));
        // Probing and failing must not opt the server into `logs`.
        assert!(find(&|m| m["type"] == "logs").is_none());

        ws.push(json!({"type":"logs.config", "debugMs":0}));
        let logs = wait_for(&|m| m["type"] == "logs");
        assert!(
            logs["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["module"] == "config" && e["code"] == "apply_failed")
        );
        let reads = || provider.health_reads.load(Ordering::SeqCst);
        if !no_probe {
            assert!(wait_until(Duration::from_secs(2), || reads() == 1));
        }
        // Answered while the health read is still out.
        probe("after-logs");
        assert!(provider.hold_health.swap(false, Ordering::SeqCst));
        if !no_probe {
            wait_for(&|m| {
                m["type"] == "logs"
                    && m["entries"].as_array().is_some_and(|entries| {
                        entries
                            .iter()
                            .any(|e| e["code"] == "node_unhealthy" && e["node"] == "HK 1")
                    })
            });
        }

        // The live watch keeps flowing on the same socket.
        *provider.sample.lock().unwrap() = Some(diagnostic_page());
        ws.push(json!({"type":"watch", "enabled":true}));
        wait_for(&|m| m["type"] == "connections" && m["flows"][0]["id"] == "live");

        // Many heartbeats, one read a minute. In steps, so the socket lease stays renewed.
        for _ in 0..11 {
            clock.advance_ms(5_000);
            std::thread::sleep(Duration::from_millis(40));
        }
        assert_eq!(reads(), usize::from(!no_probe));
        clock.advance_ms(5_000);
        if !no_probe {
            assert!(wait_until(Duration::from_secs(2), || reads() == 2));
        }
        eng.stop();
    }
}

#[test]
fn ws_401_upgrade_rejection_wipes_keychain_and_terminates_tunnel() {
    let ws = TestWsServer::start(true);
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "ws-401",
        &ws.api_url,
        55,
        now_ms,
        Some((1, now_secs + 3600, "port: 7890\n")),
    );
    let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
    let api = Arc::new(MockApi::new(Ok(rev1)));
    let clock = Arc::new(FakeClock::new(now_ms));
    let provider = Arc::new(FakeProvider::default());

    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: Some("1.6.1".to_owned()),
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );

    eng.start(1, now_secs + 3600).unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        !provider.terminations().is_empty()
    }));
    assert_eq!(provider.terminations()[0].0, REASON_REVOKED);
    assert_eq!(env.secret_store.get_token().unwrap(), None);
    assert!(env.coord.read_session_epoch().unwrap().revoked);
    eng.stop();
}

#[test]
fn resource_source_comes_from_shared_storage_and_follows_the_app_setting() {
    let ws = TestWsServer::start(false);
    let now_secs = 1_700_000_000u64;
    let cached = Some((1, now_secs + 3600, "port: 7890\n"));
    let env = seed_shared_ios_session("resource", &ws.api_url, 62, now_secs * 1000, cached);
    let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
    let api = Arc::new(MockApi::new(Ok(rev1)));
    let provider = Arc::new(FakeProvider::default());
    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: None,
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::new(FakeClock::new(now_secs * 1000)),
        fast_timing(),
    );
    let given = || provider.resource_sources.lock().unwrap().clone();
    let expected =
        |source| HostResourceSource::new(source, &env.op_cfg.api_url, "tok-shared");

    eng.apply_resource_source().unwrap();
    assert_eq!(given(), [expected(EngineResourceSource::Dingo)]);

    // The app writes the setting; the running session passes it on once.
    eng.start(1, now_secs + 3600).unwrap();
    let store = ResourceSourceStore::new(&env.data_dir);
    store.save(EngineResourceSource::Direct).unwrap();
    assert!(wait_until(Duration::from_secs(2), || given().len() == 2));
    store.save(EngineResourceSource::Dingo).unwrap();
    assert!(wait_until(Duration::from_secs(2), || given().len() == 3));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        given()[1..],
        [expected(EngineResourceSource::Direct), expected(EngineResourceSource::Dingo)]
    );
    assert_eq!(given()[1].token, None);
    eng.stop();

    env.secret_store.delete_token().unwrap();
    assert!(eng.apply_resource_source().is_err());
}

#[test]
fn cross_process_logout_and_server_switch_terminate_active_tunnel_promptly() {
    // Subcase A: explicit logout or a new session with the same account and token.
    for replacement in [None, Some("ios@example.com")] {
        let ws = TestWsServer::start(false);
        let now_secs = 1_700_000_000u64;
        let now_ms = now_secs * 1000;
        let env = seed_shared_ios_session(
            "logout-watch",
            &ws.api_url,
            61,
            now_ms,
            Some((1, now_secs + 3600, "port: 7890\n")),
        );
        let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
        let api = Arc::new(MockApi::new(Ok(rev1)));
        let clock = Arc::new(FakeClock::new(now_ms));
        let provider = Arc::new(FakeProvider::default());

        let eng = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: env.data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: None,
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: env.keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            fast_timing(),
        );
        eng.start(1, now_secs + 3600).unwrap();
        assert!(wait_until(Duration::from_secs(2), || {
            ws.active_conns.load(Ordering::SeqCst) == 1
        }));

        // Wait for two heartbeats so the monitor has sampled the initial counters.
        assert!(wait_until(Duration::from_secs(2), || {
            ws.received()
                .iter()
                .filter(|m| m["type"] == "heartbeat")
                .count()
                >= 2
        }));
        // Invalidate the epoch after the engine drain but before network transmission.
        let coord = SharedCoordinationStore::new(&env.data_dir);
        let scope = env.op_cfg.scope_fingerprint();
        *provider.on_sample.lock().unwrap() = Some(Box::new(move || {
            coord.publish_session_epoch(
                &scope, replacement, replacement.is_some(), false, now_ms + 500,
            ).unwrap();
        }));
        *provider.sample.lock().unwrap() = Some(diagnostic_page());
        assert!(wait_until(Duration::from_secs(2), || {
            env.coord.read_session_epoch().unwrap().epoch == 2
        }));
        assert!(api.uploads.lock().unwrap().is_empty());
        provider.stats.lock().unwrap().uploaded = 500_000;
        let next_hours = [dingo_core::types::Hour {
            at: now_ms / 3_600_000 * 3_600_000,
            uploaded: 23,
            downloaded: 42,
        }];
        env.state_store
            .save_hours("ios@example.com", &next_hours)
            .unwrap();
        assert!(wait_until(Duration::from_secs(2), || {
            !provider.terminations().is_empty()
        }));
        assert_eq!(provider.terminations()[0].0, REASON_LOGGED_OUT_OR_SWITCHED);
        eng.stop();
        assert_eq!(
            env.state_store.load_hours("ios@example.com").unwrap(),
            next_hours
        );
        assert!(api.reports().is_empty());
        assert!(api.uploads.lock().unwrap().is_empty());
        assert!(!ws.received().iter().any(|m| m["uploaded"] == 500_000));
        assert_eq!(env.coord.read_session_epoch().unwrap().epoch, 2);
        assert_eq!(
            env.secret_store.get_token().unwrap().as_deref(),
            Some("tok-shared")
        );
    }

    // Subcase B: App switches server via operator override file.
    {
        let ws = TestWsServer::start(false);
        let now_secs = 1_700_000_000u64;
        let now_ms = now_secs * 1000;
        let env = seed_shared_ios_session(
            "switch-watch",
            &ws.api_url,
            62,
            now_ms,
            Some((1, now_secs + 3600, "port: 7890\n")),
        );
        let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
        let api = Arc::new(MockApi::new(Ok(rev1)));
        let clock = Arc::new(FakeClock::new(now_ms));
        let provider = Arc::new(FakeProvider::default());

        let eng = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: env.data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: None,
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: env.keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            fast_timing(),
        );
        eng.start(1, now_secs + 3600).unwrap();
        assert!(wait_until(Duration::from_secs(2), || {
            ws.active_conns.load(Ordering::SeqCst) == 1
        }));

        // App switches server in App Group override store.
        let (_s2, _p2, key2) = test_keypair(99);
        let ov_store = FileOperatorOverrideStore::new(env.data_dir.clone(), "net.xvv.dingo.ios");
        ov_store
            .save(&PersistedOperatorOverride::new("https://other.example", key2))
            .unwrap();
        eng.notify_wake();

        assert!(wait_until(Duration::from_secs(2), || {
            !provider.terminations().is_empty()
        }));
        assert_eq!(provider.terminations()[0].0, REASON_LOGGED_OUT_OR_SWITCHED);
        eng.stop();
    }
}

#[test]
fn expiry_renewal_extends_deadline_and_unrenewable_expiry_terminates_tunnel() {
    let ws = TestWsServer::start(false);
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "expiry",
        &ws.api_url,
        71,
        now_ms,
        Some((1, now_secs + 100, "port: 7890\n")),
    );

    // First refresh extends expiry of same rev 1 without changing YAML -> on_renew_expiry!
    let renewed = sign_config(&env.signing, &env.device_id, 1, now_secs + 500, "port: 7890\n");
    let api = Arc::new(MockApi::new(Err(ApiError::Network("offline".to_owned()))));
    api.push_config(Ok(renewed));
    let clock = Arc::new(FakeClock::new(now_ms));
    let provider = Arc::new(FakeProvider::default());

    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: None,
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );

    eng.start(1, now_secs + 100).unwrap();
    // Since expires_at (now+100) is within EXPIRY_REFRESH_LEAD_SECS (600s), monitor renews immediately!
    assert!(wait_until(Duration::from_secs(2), || {
        !provider.renewals().is_empty()
    }));
    assert_eq!(provider.renewals()[0], (1, now_secs + 500));
    assert!(provider.terminations().is_empty());

    // Now advance clock past renewed deadline while server is offline -> hard expiry termination!
    clock.advance_ms(600 * 1000);
    eng.notify_wake();
    assert!(wait_until(Duration::from_secs(2), || {
        !provider.terminations().is_empty()
    }));
    assert_eq!(provider.terminations()[0].0, REASON_EXPIRED);
    assert_eq!(env.secret_store.get_config().unwrap(), None);
    eng.stop();
}

#[test]
fn aggregate_hourly_persistence_report_flushing_and_bounded_idempotent_stop() {
    let ws = TestWsServer::start(false);
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "telemetry",
        &ws.api_url,
        75,
        now_ms,
        Some((1, now_secs + 3600, "port: 7890\n")),
    );
    // Auto diagnostics makes the engine ask for a sample, used below as a sync point.
    let mut disk = env.state_store.load().unwrap();
    disk.diagnostics_auto = true;
    env.state_store.save(&disk).unwrap();
    let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
    let api = Arc::new(MockApi::new(Ok(rev1)));
    let clock = Arc::new(FakeClock::new(now_ms));
    let provider = Arc::new(FakeProvider::default());
    provider.set_stats(EngineStats {
        state: TunnelState::Connected,
        uploaded: 1_000,
        downloaded: 2_000,
        connected_at_ms: now_ms,
        revision: 1,
        active_tcp: 2,
        session_epoch: 0,
    });

    let eng = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: None,
        },
        Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );

    // A monitor tick requests the sample only after it has observed the counters, so
    // the request proves the initial baseline (1000/2000) has been taken.
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    *provider.on_sample.lock().unwrap() = Some(Box::new(move || observed_tx.send(()).unwrap()));
    *provider.sample.lock().unwrap() = Some(HostResponse::default());

    eng.start(1, now_secs + 3600).unwrap();
    observed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial baseline observation");

    // A metadata write from the app must survive report creation, ack, and shutdown.
    {
        let _lock = env.coord.lock_session_epoch().unwrap();
        let mut disk = env.state_store.load().unwrap();
        disk.diagnostics_auto = false;
        disk.diagnostics_opt_out = true;
        env.state_store.save(&disk).unwrap();
    }

    // Advance bytes and clock past report interval -> hourly file & report flush!
    provider.set_stats(EngineStats {
        state: TunnelState::Connected,
        uploaded: 5_000,
        downloaded: 10_000,
        connected_at_ms: now_ms,
        revision: 1,
        active_tcp: 3,
        session_epoch: 0,
    });
    clock.advance_ms(100);
    assert!(wait_until(Duration::from_secs(2), || !api.reports().is_empty()));

    // Add final bytes right before stop -> must be flushed during bounded stop!
    provider.set_stats(EngineStats {
        state: TunnelState::Connected,
        uploaded: 6_500,
        downloaded: 12_500,
        connected_at_ms: now_ms,
        revision: 1,
        active_tcp: 1,
        session_epoch: 0,
    });
    let stop_started = Instant::now();
    eng.stop();
    let stop_elapsed = stop_started.elapsed();
    assert!(
        stop_elapsed < Duration::from_secs(2),
        "stop must stay strictly bounded (< 2s), took {stop_elapsed:?}"
    );
    // Second stop call is instant & idempotent.
    eng.stop();

    // Verify total flushed aggregate bytes match observed delta (6500-1000=5500, 12500-2000=10500).
    let total_up: u64 = api.reports().iter().map(|r| r.uploaded).sum();
    let total_down: u64 = api.reports().iter().map(|r| r.downloaded).sum();
    assert_eq!(total_up, 5_500);
    assert_eq!(total_down, 10_500);
    let disk = env.state_store.load().unwrap();
    assert!(disk.diagnostics_opt_out && !disk.diagnostics_auto);

    // Verify shared 35-day local hours persisted in App Group FileStateStore.
    let hours = env.state_store.load_hours("ios@example.com").unwrap();
    assert_eq!(hours.len(), 1);
    assert_eq!(hours[0].uploaded, 5_500);
    assert_eq!(hours[0].downloaded, 10_500);

    // Verify App Group WsLease was cleanly released.
    assert!(!env.coord.is_extension_ws_active(clock.now_ms(), WS_LEASE_TTL_MS));
}

#[derive(Default)]
struct CoordinatedHostBridge {
    resp: Mutex<HostResponse>,
}

impl HostBridge for CoordinatedHostBridge {
    fn request(&self, _req: &HostRequest) -> HostResponse {
        self.resp.lock().unwrap().clone()
    }
}

#[test]
fn app_and_extension_never_compete_for_websocket_across_full_lifecycle() {
    exercise_app_handoff(false);
}

#[test]
fn extension_rechecks_lease_when_another_worker_takes_over_during_collection() {
    exercise_app_handoff(true);
}

fn exercise_app_handoff(replace_lease: bool) {
    let ws = TestWsServer::start(false);
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;
    let env = seed_shared_ios_session(
        "no-ws-compete",
        &ws.api_url,
        83,
        now_ms,
        Some((1, now_secs + 3600, "port: 7890\n")),
    );
    // Legacy explicitly disabled account, including a Settings restart.
    let mut disk = env.state_store.load().unwrap();
    disk.diagnostics_opt_out = true;
    env.state_store.save(&disk).unwrap();
    let rev1 = sign_config(&env.signing, &env.device_id, 1, now_secs + 3600, "port: 7890\n");
    let api = Arc::new(MockApi::new(Ok(rev1)));
    let clock = Arc::new(FakeClock::new(now_ms));

    // 1. Start iOS App DingoService while tunnel is disconnected.
    let app_host = Arc::new(CoordinatedHostBridge::default());
    let app_svc = Arc::new(DingoService::new_with_options(
        OperatorConfigState::Configured(env.op_cfg.clone()),
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&app_host) as Arc<dyn HostBridge>,
        Arc::clone(&env.state_store) as Arc<dyn StateStore>,
        Arc::clone(&env.secret_store),
        Arc::clone(&clock) as Arc<dyn Clock>,
        ServicePlatformPolicy::ios_app(),
        Some(env.coord.clone()),
    ));
    app_svc.start_realtime_with_config(fast_timing().realtime);

    // Phase 1: App owns the sole WebSocket while disconnected.
    assert!(wait_until(Duration::from_secs(2), || {
        ws.active_conns.load(Ordering::SeqCst) == 1
    }));
    assert_eq!(ws.max_concurrent.load(Ordering::SeqCst), 1);

    // Phase 2: User connects -> App proactively yields its WS BEFORE Extension starts!
    *app_host.resp.lock().unwrap() = HostResponse {
        state: TunnelState::Connected,
        connected_at: Some(now_ms),
        revision: 1,
        ..HostResponse::default()
    };
    let conn_snap = app_svc.handle_request(ClientRequest::Connect);
    assert_eq!(conn_snap.state, TunnelState::Connected);
    assert!(app_svc.is_ws_yielded());
    assert!(wait_until(Duration::from_secs(2), || {
        ws.active_conns.load(Ordering::SeqCst) == 0
    }));

    // Extension starts and takes exclusive WS ownership via App Group WsLease.
    let provider = Arc::new(FakeProvider::default());
    let ext = TunnelControlEngine::new_with_deps(
        TunnelControlConfigInput {
            data_dir: env.data_dir.clone(),
            app_bundle_id: "net.xvv.dingo.ios".to_owned(),
            default_server_url: None,
            default_server_key: None,
            product_version: Some("1.6.1".to_owned()),
        },
        provider.clone(),
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(SharedKeychainFactory {
            backend: env.keychain.clone(),
        }),
        Arc::clone(&clock) as Arc<dyn Clock>,
        fast_timing(),
    );
    *provider.sample.lock().unwrap() = Some(diagnostic_page());
    ext.start(1, now_secs + 3600).unwrap();
    let disk = env.state_store.load().unwrap();
    assert!(disk.diagnostics_opt_out && !disk.diagnostics_auto);

    assert!(wait_until(Duration::from_secs(2), || {
        ws.active_conns.load(Ordering::SeqCst) == 1 && ws.total_conns.load(Ordering::SeqCst) >= 2
    }));
    // App polls status repeatedly while tunnel is active -> must STAY yielded!
    for _ in 0..3 {
        let _ = app_svc.handle_request(ClientRequest::Status);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(app_svc.is_ws_yielded());
    assert_eq!(ws.active_conns.load(Ordering::SeqCst), 1);

    // Watch is independent of the upload switch and does not consume the ended page.
    ws.push(json!({"type":"watch", "enabled":true}));
    assert!(wait_until(Duration::from_secs(2), || {
        ws.received().iter().any(|m| m["type"] == "connections" && m["flows"][0]["id"] == "live")
    }));
    ws.push(json!({"type":"watch", "enabled":false}));

    // Probes go straight to the provider, for the running revision only.
    ws.push(json!({"type":"probe", "id":"p-1", "revision":1, "kind":"node", "node":"HK 1"}));
    ws.push(json!({"type":"probe", "id":"p-2", "revision":9, "kind":"dns"}));
    let reply = |id: &str| ws.received().into_iter().find(|m| m["id"] == id);
    assert!(wait_until(Duration::from_secs(2), || reply("p-1").is_some() && reply("p-2").is_some()));
    let replies = [reply("p-1").unwrap(), reply("p-2").unwrap()];
    // The second may arrive while the first still holds the slot.
    assert_eq!(replies[0]["results"][0]["latencyMs"], 42);
    assert!(replies[1]["error"] == "revision" || replies[1]["error"] == "busy");
    assert!(provider.sample.lock().unwrap().is_some());
    assert!(api.uploads.lock().unwrap().is_empty());

    assert!(app_svc.handle_request(ClientRequest::Diagnostics { enabled: true }).diagnostics);
    assert!(wait_until(Duration::from_secs(2), || provider.sample.lock().unwrap().is_none()));
    // The old page predates re-enabling, so only this new sample may be sent.
    let mut fresh = diagnostic_page();
    fresh.connections[0].started_at = now_ms + 1;
    fresh.connections[0].ended_at = now_ms + 2;
    *provider.sample.lock().unwrap() = Some(fresh.clone());
    assert!(wait_until(Duration::from_secs(2), || api.uploads.lock().unwrap().len() == 1));
    assert_eq!(api.uploads.lock().unwrap()[0].2, fresh.connections);

    // Even if the app sees the same ended page on a status poll, the extension
    // is the only uploader while it holds the lease.
    app_host.resp.lock().unwrap().connections = fresh.connections.clone();
    assert!(app_svc.handle_request(ClientRequest::Status).diagnostics);
    assert_eq!(api.uploads.lock().unwrap().len(), 1);
    app_host.resp.lock().unwrap().connections.clear();

    // Toggle during a config request. Its writeback must preserve the app preference.
    let app = app_svc.clone();
    *api.on_fetch.lock().unwrap() = Some(Box::new(move || {
        assert!(!app.handle_request(ClientRequest::Diagnostics { enabled: false }).diagnostics);
    }));
    ext.sync_now().unwrap();
    let disk = env.state_store.load().unwrap();
    assert!(disk.diagnostics_opt_out && !disk.diagnostics_auto);
    *provider.sample.lock().unwrap() = Some(fresh);
    std::thread::sleep(Duration::from_millis(120));
    assert!(provider.sample.lock().unwrap().is_some());
    assert_eq!(api.uploads.lock().unwrap().len(), 1);

    if replace_lease {
        // Hand off the lease between drain and POST. The old worker must discard its page.
        let coord = env.coord.clone();
        let scope = env.op_cfg.scope_fingerprint();
        *provider.on_sample.lock().unwrap() = Some(Box::new(move || {
            coord.upsert_extension_ws_lease("successor", &scope, now_ms).unwrap();
        }));
        assert!(app_svc.handle_request(ClientRequest::Diagnostics { enabled: true }).diagnostics);
        assert!(wait_until(Duration::from_secs(2), || {
            env.coord.read_ws_lease().is_some_and(|lease| lease.session_id == "successor")
        }));
        ext.stop();
        assert_eq!(api.uploads.lock().unwrap().len(), 1);
        assert_eq!(env.coord.read_ws_lease().unwrap().session_id, "successor");
        env.coord.release_extension_ws_lease("successor").unwrap();
    } else {
        ext.stop();
        assert!(env.coord.read_ws_lease().is_none());
    }

    // Phase 3: Disconnect -> App cleanly reclaims WS!
    assert!(wait_until(Duration::from_secs(2), || {
        ws.active_conns.load(Ordering::SeqCst) == 0
    }));
    *app_host.resp.lock().unwrap() = HostResponse::default();
    let disc_snap = app_svc.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc_snap.state, TunnelState::Disconnected);
    assert!(!app_svc.is_ws_yielded());

    assert!(wait_until(Duration::from_secs(2), || {
        ws.active_conns.load(Ordering::SeqCst) == 1 && ws.total_conns.load(Ordering::SeqCst) >= 3
    }));

    // CRITICAL INVARIANT: Across connect, active tunnel, status polling, and disconnect,
    // concurrent WebSocket count NEVER exceeded 1!
    assert_eq!(
        ws.max_concurrent.load(Ordering::SeqCst),
        1,
        "App and Extension must NEVER hold competing WebSockets simultaneously"
    );

    drop(app_svc);
}

#[test]
fn c_abi_symbols_handle_nulls_prepare_start_sync_wake_stop_and_destroy_safely() {
    unsafe extern "C" fn cb_stats(_ctx: *mut libc::c_void, out: *mut DingoTunnelEngineStats) -> bool {
        if let Some(s) = unsafe { out.as_mut() } {
            s.state = 2;
            s.revision = 1;
            s.active_tcp = 1;
        }
        true
    }
    unsafe extern "C" fn cb_reload(
        _ctx: *mut libc::c_void,
        _yaml: *const libc::c_char,
        _rev: u64,
        _exp: u64,
        _diag: bool,
        _err: *mut libc::c_char,
        _err_len: usize,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn cb_renew(_ctx: *mut libc::c_void, _rev: u64, _exp: u64) -> bool {
        true
    }
    unsafe extern "C" fn cb_term(
        _ctx: *mut libc::c_void,
        _code: u32,
        _reason: *const libc::c_char,
    ) {
    }

    unsafe {
        // NULL safety across all exported C ABI symbols.
        assert!(dingo_tunnel_control_create(ptr::null(), ptr::null()).is_null());
        assert_eq!(dingo_tunnel_control_start(ptr::null_mut(), 1, 100), -1);
        dingo_tunnel_control_notify_wake(ptr::null_mut());
        dingo_tunnel_control_stop(ptr::null_mut());
        dingo_tunnel_control_destroy(ptr::null_mut());
        dingo_tunnel_control_free_start_config(ptr::null_mut());
        dingo_tunnel_control_free_string(ptr::null_mut());

        let null_sync = dingo_tunnel_control_sync_now(ptr::null_mut());
        assert!(!null_sync.is_null());
        let null_sync_json: Value =
            serde_json::from_str(CStr::from_ptr(null_sync).to_str().unwrap()).unwrap();
        assert_eq!(null_sync_json["ok"], false);
        dingo_tunnel_control_free_string(null_sync);

        // Create real handle pointing at isolated temp App Group dir (unconfigured -> clean errors).
        let dir = TempDir::new("c-abi");
        let c_group = CString::new(dir.0.to_str().unwrap()).unwrap();
        let c_bundle = CString::new("net.xvv.dingo.ios").unwrap();
        let c_ver = CString::new("1.6.1").unwrap();

        let cfg = DingoTunnelControlConfig {
            app_group_dir: c_group.as_ptr(),
            app_bundle_id: c_bundle.as_ptr(),
            default_server_url: ptr::null(),
            default_server_key: ptr::null(),
            product_version: c_ver.as_ptr(),
        };
        let cbs = DingoTunnelControlCallbacks {
            ctx: ptr::null_mut(),
            get_stats: Some(cb_stats),
            on_reload_config: Some(cb_reload),
            on_renew_expiry: Some(cb_renew),
            on_terminate_tunnel: Some(cb_term),
            control_snapshot: None,
            on_resource_source: None,
            release_ctx: None,
            control_probe: None,
        };

        let handle = dingo_tunnel_control_create(&cfg, &cbs);
        assert!(!handle.is_null());

        let start_cfg = dingo_tunnel_control_prepare_start_config(handle, false);
        assert!(!start_cfg.is_null());
        assert!(!(*start_cfg).error.is_null());
        assert!((*start_cfg).yaml.is_null());
        assert!(!(*start_cfg).diagnostics);
        dingo_tunnel_control_free_start_config(start_cfg);

        let sync_res = dingo_tunnel_control_sync_now(handle);
        assert!(!sync_res.is_null());
        let sync_json: Value =
            serde_json::from_str(CStr::from_ptr(sync_res).to_str().unwrap()).unwrap();
        assert_eq!(sync_json["ok"], false);
        dingo_tunnel_control_free_string(sync_res);

        let correlated = dingo_tunnel_control_sync_now_with_context(handle, 41, 99);
        assert!(!correlated.is_null());
        let reply: Value =
            serde_json::from_str(CStr::from_ptr(correlated).to_str().unwrap()).unwrap();
        dingo_tunnel_control_free_string(correlated);
        assert_eq!(reply["requestId"], 41);
        assert_eq!(reply["sessionEpoch"], 0);
        assert_eq!(reply["errorKind"], "staleSession");
        assert_eq!(reply["ok"], false);

        let status_res = dingo_tunnel_control_status(handle, 42);
        assert!(!status_res.is_null());
        let status_json: Value =
            serde_json::from_str(CStr::from_ptr(status_res).to_str().unwrap()).unwrap();
        assert_eq!(status_json["requestId"], 42);
        assert!(status_json["sessionEpoch"].is_number());
        dingo_tunnel_control_free_string(status_res);

        dingo_tunnel_control_notify_wake(handle);
        dingo_tunnel_control_stop(handle);
        dingo_tunnel_control_destroy(handle);
    }
}
