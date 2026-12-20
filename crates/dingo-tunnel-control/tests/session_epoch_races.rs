use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use dingo_core::api::{ApiError, ControlApi, ServiceDiscovery};
use dingo_core::config::{
    OperatorConfig, OperatorConfigState, build_signing_message, parse_operator_pair,
};
use dingo_core::coordination::SharedCoordinationStore;
use dingo_core::host::HostBridge;
use dingo_core::i18n::Locale;
use dingo_core::operator::{OperatorManager, OperatorRequest, OperatorResponse, RequestContext};
use dingo_core::service::realtime::RealtimeConfig;
use dingo_core::service::{Clock, DingoService, ServicePlatformPolicy};
use dingo_core::storage::{
    FileOperatorOverrideStore, FileStateStore, KeychainBackend, OperatorOverrideStore,
    PersistedOperatorOverride, PinSource, SecretStore, SharedKeychainSecretStore, StateStore,
    StorageScope,
};
use dingo_core::types::{
    ClientRequest, ConfigApiResponse, DeviceInfo, DiagnosticConnection, HostAction, HostRequest,
    HostResponse, LoginApiResponse, TrafficReport, TunnelState, VerifiedConfig,
};
use dingo_core::ProductInfo;
use dingo_tunnel_control::engine::{
    ControlTiming, EngineStats, REASON_LOGGED_OUT_OR_SWITCHED, SecretStoreFactory,
    TunnelControlConfigInput, TunnelControlEngine, TunnelProviderAdapter,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("dingo-race-{prefix}-{}", Uuid::new_v4()));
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

#[derive(Default)]
struct FakeHost {
    resp: Mutex<HostResponse>,
    requests: Mutex<Vec<HostRequest>>,
}

impl FakeHost {
    fn set_response(&self, resp: HostResponse) {
        *self.resp.lock().unwrap() = resp;
    }

    fn take_requests(&self) -> Vec<HostRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl HostBridge for FakeHost {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.requests.lock().unwrap().push(req.clone());
        if req.action == HostAction::Disconnect {
            let mut resp = self.resp.lock().unwrap();
            resp.state = TunnelState::Disconnected;
            resp.connected_at = None;
            resp.revision = 0;
            return resp.clone();
        }
        self.resp.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct FakeProvider {
    stats: Mutex<EngineStats>,
    reloads: Mutex<Vec<(String, u64, u64)>>,
    terminations: Mutex<Vec<(u32, String)>>,
}

impl FakeProvider {
    fn reloads(&self) -> Vec<(String, u64, u64)> {
        self.reloads.lock().unwrap().clone()
    }

    fn terminations(&self) -> Vec<(u32, String)> {
        self.terminations.lock().unwrap().clone()
    }
}

impl TunnelProviderAdapter for FakeProvider {
    fn get_stats(&self) -> Option<EngineStats> {
        Some(*self.stats.lock().unwrap())
    }

    fn reload_config(&self, yaml: &str, revision: u64, expires_at_secs: u64) -> Result<(), String> {
        self.reloads
            .lock()
            .unwrap()
            .push((yaml.to_owned(), revision, expires_at_secs));
        self.stats.lock().unwrap().revision = revision;
        Ok(())
    }

    fn renew_expiry(&self, _revision: u64, _expires_at_secs: u64) -> bool {
        true
    }

    fn terminate_tunnel(&self, reason_code: u32, reason: &str) {
        self.terminations
            .lock()
            .unwrap()
            .push((reason_code, reason.to_owned()));
        self.stats.lock().unwrap().state = TunnelState::Disconnected;
    }
}

/// Deterministic two-step gate to pause an old extension's in-flight HTTP call while the App
/// performs same-account re-login or server switch, then release the stale response.
struct FlightGate {
    state: Mutex<(bool, bool)>, // (entered, released)
    cvar: Condvar,
}

impl FlightGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
        })
    }

    fn enter_and_wait(&self) {
        let mut g = self.state.lock().unwrap();
        g.0 = true;
        self.cvar.notify_all();
        while !g.1 {
            g = self.cvar.wait(g).unwrap();
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let mut g = self.state.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while !g.0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cvar
                .wait_timeout(g, deadline.saturating_duration_since(now))
                .unwrap();
            g = next;
        }
        true
    }

    fn release(&self) {
        let mut g = self.state.lock().unwrap();
        g.1 = true;
        self.cvar.notify_all();
    }
}

struct GatedRaceApi {
    login_response: Mutex<LoginApiResponse>,
    config_by_token: Mutex<HashMap<String, Result<ConfigApiResponse, ApiError>>>,
    gate_for_token: Mutex<Option<(String, Arc<FlightGate>)>>,
    report_result_by_token: Mutex<HashMap<String, Result<(), ApiError>>>,
    report_gate_for_token: Mutex<Option<(String, Arc<FlightGate>)>>,
}

impl GatedRaceApi {
    fn new(login: LoginApiResponse) -> Self {
        Self {
            login_response: Mutex::new(login),
            config_by_token: Mutex::new(HashMap::new()),
            gate_for_token: Mutex::new(None),
            report_result_by_token: Mutex::new(HashMap::new()),
            report_gate_for_token: Mutex::new(None),
        }
    }

    fn set_config(&self, token: &str, res: Result<ConfigApiResponse, ApiError>) {
        self.config_by_token
            .lock()
            .unwrap()
            .insert(token.to_owned(), res);
    }

    fn set_gate(&self, token: &str, gate: Arc<FlightGate>) {
        *self.gate_for_token.lock().unwrap() = Some((token.to_owned(), gate));
    }

    fn set_report_result(&self, token: &str, res: Result<(), ApiError>) {
        self.report_result_by_token
            .lock()
            .unwrap()
            .insert(token.to_owned(), res);
    }

    fn set_report_gate(&self, token: &str, gate: Arc<FlightGate>) {
        *self.report_gate_for_token.lock().unwrap() = Some((token.to_owned(), gate));
    }
}

impl ControlApi for GatedRaceApi {
    fn login(
        &self,
        _api_url: &str,
        _email: &str,
        _password: &str,
        _device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        let resp = self.login_response.lock().unwrap();
        Ok(LoginApiResponse {
            token: resp.token.clone(),
            account: resp.account.clone(),
        })
    }

    fn get_config(&self, _api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError> {
        let maybe_gate = {
            let mut g = self.gate_for_token.lock().unwrap();
            if g.as_ref().is_some_and(|(t, _)| t == token) {
                g.take().map(|(_, gate)| gate)
            } else {
                None
            }
        };
        if let Some(gate) = maybe_gate {
            gate.enter_and_wait();
        }
        let map = self.config_by_token.lock().unwrap();
        match map.get(token) {
            Some(Ok(c)) => Ok(ConfigApiResponse {
                revision: c.revision,
                expires_at: c.expires_at,
                device_id: c.device_id.clone(),
                yaml: c.yaml.clone(),
                signature: c.signature.clone(),
            }),
            Some(Err(e)) => Err(e.clone()),
            None => Err(ApiError::Unauthorized(format!("unknown token {token}"))),
        }
    }

    fn post_report(
        &self,
        _api_url: &str,
        token: &str,
        _report: &TrafficReport,
    ) -> Result<(), ApiError> {
        let maybe_gate = {
            let mut g = self.report_gate_for_token.lock().unwrap();
            if g.as_ref().is_some_and(|(t, _)| t == token) {
                g.take().map(|(_, gate)| gate)
            } else {
                None
            }
        };
        if let Some(gate) = maybe_gate {
            gate.enter_and_wait();
        }
        match self.report_result_by_token.lock().unwrap().get(token) {
            Some(res) => res.clone(),
            None => Ok(()),
        }
    }

    fn post_diagnostics(
        &self,
        _api_url: &str,
        _token: &str,
        _connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        Ok(())
    }

    fn logout(&self, _api_url: &str, _token: &str) -> Result<(), ApiError> {
        Ok(())
    }
}

struct StubDiscovery;

impl ServiceDiscovery for StubDiscovery {
    fn discover_service(
        &self,
        _raw_url: &str,
    ) -> Result<dingo_core::types::DiscoveredService, ApiError> {
        Err(ApiError::Network("unused".to_owned()))
    }
}

struct TestWsServer {
    api_url: String,
    outbound_tx: tokio::sync::broadcast::Sender<String>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestWsServer {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let (outbound_tx, _) = tokio::sync::broadcast::channel::<String>(32);
        let outbound_tx_c = outbound_tx.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_c = Arc::clone(&shutdown);

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                while !shutdown_c.load(Ordering::Acquire) {
                    let accept =
                        tokio::time::timeout(Duration::from_millis(30), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept else {
                        continue;
                    };
                    let mut out_rx = outbound_tx_c.subscribe();
                    tokio::spawn(async move {
                        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                            return;
                        };
                        loop {
                            tokio::select! {
                                pushed = out_rx.recv() => {
                                    if let Ok(txt) = pushed
                                        && ws.send(Message::Text(txt.into())).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                msg = ws.next() => {
                                    match msg {
                                        Some(Ok(Message::Text(_) | Message::Ping(_) | Message::Pong(_))) => {}
                                        _ => break,
                                    }
                                }
                            }
                        }
                    });
                }
            });
        });

        Self {
            api_url: format!("http://127.0.0.1:{port}"),
            outbound_tx,
            shutdown,
            handle: Some(handle),
        }
    }

    fn push(&self, val: Value) {
        let _ = self.outbound_tx.send(val.to_string());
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

fn race_timing(monitor_interval: Duration) -> ControlTiming {
    ControlTiming {
        realtime: RealtimeConfig {
            heartbeat_interval: Duration::from_secs(30),
            watch_interval: Duration::from_secs(30),
            ping_interval: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            backoff_initial: Duration::from_millis(40),
            backoff_max: Duration::from_millis(150),
            legacy_backoff: Duration::from_millis(150),
            stable_reset_duration: Duration::from_millis(200),
            tls_config_override: None,
            device_info_override: Some(Some(DeviceInfo {
                name: None,
                model: None,
                model_id: None,
                os: Some("iOS".to_owned()),
                os_version: Some("18.2".to_owned()),
                arch: Some("arm64".to_owned()),
                app_version: Some("1.6.1".to_owned()),
            })),
        },
        lease_heartbeat_interval: Duration::from_millis(80),
        monitor_interval,
        sync_interval: Duration::from_secs(300),
        sync_retry_backoff: Duration::from_millis(40),
        report_interval: Duration::from_millis(40),
        report_flush_retry: Duration::from_millis(40),
        stop_timeout: Duration::from_millis(1_500),
        shutdown_flush_timeout: Duration::from_millis(500),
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
fn same_account_relogin_blocks_old_extension_late_401_and_config_writeback_during_live_sync() {
    for late_is_401 in [true, false] {
        let ws = TestWsServer::start();
        let now_secs = 1_700_000_000u64;
        let now_ms = now_secs * 1000;
        let dir = TempDir::new(if late_is_401 { "relogin-401" } else { "relogin-cfg" });
        let data_dir = dir.0.join("dingo");
        fs::create_dir_all(&data_dir).unwrap();

        let (signing, pub_bytes, key_b64) = test_keypair(if late_is_401 { 71 } else { 72 });
        let op_cfg = OperatorConfig {
            api_url: ws.api_url.clone(),
            config_key: pub_bytes,
        };
        let op_state = OperatorConfigState::Configured(op_cfg.clone());
        let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);

        let override_store = FileOperatorOverrideStore::new(data_dir.clone(), "net.xvv.dingo.ios");
        override_store
            .save(&PersistedOperatorOverride::new(&ws.api_url, &key_b64))
            .unwrap();

        let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
        let mut persisted = state_store.load().unwrap();
        persisted.account = Some("ios@example.com".to_owned());
        persisted.reporting = true;
        let device_id = persisted.device_id.clone();

        let keychain = SharedMemoryKeychain::default();
        let secret_store: Arc<dyn SecretStore> =
            Arc::new(SharedKeychainSecretStore::new(scope.clone(), keychain.clone()));
        secret_store.set_token("tok-old").unwrap();
        let rev1 = sign_config(&signing, &device_id, 1, now_secs + 3600, "port: 7890\n");
        secret_store.set_config(&to_verified(&rev1)).unwrap();
        persisted.min_revision = 1;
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

        let rev2_new = sign_config(&signing, &device_id, 2, now_secs + 7200, "port: 7892\n");
        let rev3_old = sign_config(&signing, &device_id, 3, now_secs + 9000, "port: 7899\n");

        let api = Arc::new(GatedRaceApi::new(LoginApiResponse {
            token: "tok-new".to_owned(),
            account: "ios@example.com".to_owned(),
        }));
        api.set_config("tok-new", Ok(rev2_new));
        if late_is_401 {
            api.set_config("tok-old", Err(ApiError::Unauthorized("revoked".to_owned())));
        } else {
            api.set_config("tok-old", Ok(rev3_old));
        }

        let gate = FlightGate::new();
        api.set_gate("tok-old", Arc::clone(&gate));

        let clock = Arc::new(FakeClock::new(now_ms));
        let provider = Arc::new(FakeProvider::default());
        provider.stats.lock().unwrap().state = TunnelState::Connected;
        provider.stats.lock().unwrap().revision = 1;

        // Long monitor interval so the paused in-flight `sync_now()` thread owns the race window.
        let ext = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: Some("1.6.1".to_owned()),
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            race_timing(Duration::from_secs(30)),
        );
        ext.start(1, now_secs + 3600).unwrap();

        let host = Arc::new(FakeHost::default());
        host.set_response(HostResponse {
            state: TunnelState::Connected,
            connected_at: Some(now_ms),
            revision: 1,
            ..HostResponse::default()
        });
        let app = DingoService::new_with_options(
            op_state,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&host) as Arc<dyn HostBridge>,
            Arc::clone(&state_store) as Arc<dyn StateStore>,
            Arc::clone(&secret_store),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );

        // 1. Old extension enters `perform_session_sync` with `tok-old` and pauses mid-HTTP.
        let ext_c = Arc::clone(&ext);
        let sync_thread = std::thread::spawn(move || ext_c.sync_now());
        assert!(
            gate.wait_entered(Duration::from_secs(2)),
            "old extension should reach get_config(tok-old)"
        );

        // 2. App performs same-account re-login -> writes `tok-new`, bumps epoch 1 -> 2,
        //    disconnects old tunnel, and saves new rev 2 config.
        let login_snap = app.handle_request(ClientRequest::Login {
            email: "ios@example.com".to_owned(),
            password: "pw".to_owned(),
        });
        assert_eq!(login_snap.account.as_deref(), Some("ios@example.com"));
        assert_eq!(login_snap.session_epoch, 2);
        assert_eq!(login_snap.revision, 2);
        assert!(
            host.take_requests().iter().any(|r| r.action == HostAction::Disconnect),
            "same-account iOS re-login must disconnect the superseded tunnel"
        );

        // 3. Release old extension's delayed 401 or rev 3 config response.
        gate.release();
        let sync_err = sync_thread
            .join()
            .unwrap()
            .expect_err("stale extension sync must fail");
        assert!(
            sync_err.to_ascii_lowercase().contains("stale"),
            "expected stale session error, got: {sync_err}"
        );

        // 4. Verify new session's Keychain, config, PersistedState, and SessionEpoch are intact,
        //    and the old extension terminated as superseded (never REASON_REVOKED).
        assert_eq!(
            secret_store.get_token().unwrap().as_deref(),
            Some("tok-new")
        );
        let stored_cfg = secret_store.get_config().unwrap().unwrap();
        assert_eq!(stored_cfg.revision, 2);
        assert_eq!(stored_cfg.yaml, "port: 7892\n");
        let stored_state = state_store.load().unwrap();
        assert_eq!(stored_state.account.as_deref(), Some("ios@example.com"));
        assert_eq!(stored_state.min_revision, 2);
        assert!(stored_state.reporting);
        let ep = coord.read_session_epoch().unwrap();
        assert_eq!(ep.epoch, 2);
        assert!(ep.signed_in);
        assert!(!ep.revoked);
        assert_eq!(ep.account.as_deref(), Some("ios@example.com"));

        assert!(provider.reloads().is_empty());
        let terms = provider.terminations();
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0].0, REASON_LOGGED_OUT_OR_SWITCHED);

        let app_status = app.handle_request(ClientRequest::Status);
        assert_eq!(app_status.account.as_deref(), Some("ios@example.com"));
        assert_eq!(app_status.session_epoch, 2);
        assert_eq!(app_status.revision, 2);
        assert!(app_status.error.is_none());

        ext.stop();
    }
}

#[test]
fn same_account_relogin_blocks_prepare_and_ws_revocation_and_report_401_from_clobbering_new_session()
{
    let now_secs = 1_700_000_000u64;
    let now_ms = now_secs * 1000;

    // Part 1: `prepare_start_config(true)` late 401 and late rev 3 write-back across re-login.
    for late_is_401 in [true, false] {
        let dir = TempDir::new(if late_is_401 { "prep-401" } else { "prep-cfg" });
        let data_dir = dir.0.join("dingo");
        fs::create_dir_all(&data_dir).unwrap();

        let (signing, pub_bytes, key_b64) = test_keypair(if late_is_401 { 73 } else { 74 });
        let api_url = "https://prep-race.example";
        let op_cfg = OperatorConfig {
            api_url: api_url.to_owned(),
            config_key: pub_bytes,
        };
        let op_state = OperatorConfigState::Configured(op_cfg.clone());
        let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);

        FileOperatorOverrideStore::new(data_dir.clone(), "net.xvv.dingo.ios")
            .save(&PersistedOperatorOverride::new(api_url, &key_b64))
            .unwrap();

        let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
        let mut persisted = state_store.load().unwrap();
        persisted.account = Some("ios@example.com".to_owned());
        persisted.reporting = true;
        persisted.min_revision = 1;
        let device_id = persisted.device_id.clone();
        state_store.save(&persisted).unwrap();

        let keychain = SharedMemoryKeychain::default();
        let secret_store: Arc<dyn SecretStore> =
            Arc::new(SharedKeychainSecretStore::new(scope, keychain.clone()));
        let rev1 = sign_config(&signing, &device_id, 1, now_secs + 3600, "port: 7890\n");
        secret_store.set_token("tok-old").unwrap();
        secret_store.set_config(&to_verified(&rev1)).unwrap();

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

        let rev2_new = sign_config(&signing, &device_id, 2, now_secs + 7200, "port: 7892\n");
        let rev3_old = sign_config(&signing, &device_id, 3, now_secs + 9000, "port: 7899\n");

        let api = Arc::new(GatedRaceApi::new(LoginApiResponse {
            token: "tok-new".to_owned(),
            account: "ios@example.com".to_owned(),
        }));
        api.set_config("tok-new", Ok(rev2_new));
        if late_is_401 {
            api.set_config("tok-old", Err(ApiError::Unauthorized("revoked".to_owned())));
        } else {
            api.set_config("tok-old", Ok(rev3_old));
        }
        let gate = FlightGate::new();
        api.set_gate("tok-old", Arc::clone(&gate));

        let clock = Arc::new(FakeClock::new(now_ms));
        let ext = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: None,
            },
            Arc::new(FakeProvider::default()),
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            race_timing(Duration::from_secs(30)),
        );
        let app = DingoService::new_with_options(
            op_state,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(FakeHost::default()),
            Arc::clone(&state_store) as Arc<dyn StateStore>,
            Arc::clone(&secret_store),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );

        let ext_c = Arc::clone(&ext);
        let prep_thread = std::thread::spawn(move || ext_c.prepare_start_config(true));
        assert!(gate.wait_entered(Duration::from_secs(2)));

        let snap = app.handle_request(ClientRequest::Login {
            email: "ios@example.com".to_owned(),
            password: "pw".to_owned(),
        });
        assert_eq!(snap.session_epoch, 2);
        assert_eq!(snap.revision, 2);

        gate.release();
        let err = prep_thread.join().unwrap().unwrap_err();
        assert!(err.to_ascii_lowercase().contains("stale"), "got {err}");

        assert_eq!(
            secret_store.get_token().unwrap().as_deref(),
            Some("tok-new")
        );
        assert_eq!(secret_store.get_config().unwrap().unwrap().revision, 2);
        assert_eq!(state_store.load().unwrap().min_revision, 2);
        let ep = coord.read_session_epoch().unwrap();
        assert_eq!(ep.epoch, 2);
        assert!(ep.signed_in && !ep.revoked);
    }

    // Part 2: Late `POST /v1/reports` 401 AND late WS `session.revoked` arriving after re-login.
    for use_report_401 in [true, false] {
        let ws = TestWsServer::start();
        let dir = TempDir::new(if use_report_401 { "report-401" } else { "ws-revoked" });
        let data_dir = dir.0.join("dingo");
        fs::create_dir_all(&data_dir).unwrap();

        let (signing, pub_bytes, key_b64) = test_keypair(if use_report_401 { 75 } else { 76 });
        let op_cfg = OperatorConfig {
            api_url: ws.api_url.clone(),
            config_key: pub_bytes,
        };
        let op_state = OperatorConfigState::Configured(op_cfg.clone());
        let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);

        FileOperatorOverrideStore::new(data_dir.clone(), "net.xvv.dingo.ios")
            .save(&PersistedOperatorOverride::new(&ws.api_url, &key_b64))
            .unwrap();

        let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
        let mut persisted = state_store.load().unwrap();
        persisted.account = Some("ios@example.com".to_owned());
        persisted.reporting = true;
        persisted.min_revision = 1;
        if use_report_401 {
            persisted.pending_reports.push(TrafficReport {
                id: "rep-old".to_owned(),
                revision: 1,
                started_at: now_ms - 5_000,
                ended_at: now_ms - 1_000,
                uploaded: 100,
                downloaded: 200,
            });
        }
        let device_id = persisted.device_id.clone();
        state_store.save(&persisted).unwrap();

        let keychain = SharedMemoryKeychain::default();
        let secret_store: Arc<dyn SecretStore> =
            Arc::new(SharedKeychainSecretStore::new(scope, keychain.clone()));
        let rev1 = sign_config(&signing, &device_id, 1, now_secs + 3600, "port: 7890\n");
        let rev2 = sign_config(&signing, &device_id, 2, now_secs + 7200, "port: 7892\n");
        secret_store.set_token("tok-old").unwrap();
        secret_store.set_config(&to_verified(&rev1)).unwrap();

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

        let api = Arc::new(GatedRaceApi::new(LoginApiResponse {
            token: "tok-new".to_owned(),
            account: "ios@example.com".to_owned(),
        }));
        api.set_config("tok-old", Ok(rev1));
        api.set_config("tok-new", Ok(rev2));

        let report_gate = FlightGate::new();
        if use_report_401 {
            api.set_report_result("tok-old", Err(ApiError::Unauthorized("revoked".to_owned())));
            api.set_report_gate("tok-old", Arc::clone(&report_gate));
        }

        let clock = Arc::new(FakeClock::new(now_ms));
        let provider = Arc::new(FakeProvider::default());
        let ext = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: None,
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            race_timing(if use_report_401 {
                Duration::from_millis(30)
            } else {
                Duration::from_secs(30)
            }),
        );
        let app = DingoService::new_with_options(
            op_state,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(FakeHost::default()),
            Arc::clone(&state_store) as Arc<dyn StateStore>,
            Arc::clone(&secret_store),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );

        ext.start(1, now_secs + 3600).unwrap();

        if use_report_401 {
            assert!(
                report_gate.wait_entered(Duration::from_secs(2)),
                "old extension should flush queued report under tok-old"
            );
            let snap = app.handle_request(ClientRequest::Login {
                email: "ios@example.com".to_owned(),
                password: "pw".to_owned(),
            });
            assert_eq!(snap.session_epoch, 2);
            report_gate.release();
        } else {
            // Give WS time to connect before App re-logs in.
            std::thread::sleep(Duration::from_millis(120));
            let snap = app.handle_request(ClientRequest::Login {
                email: "ios@example.com".to_owned(),
                password: "pw".to_owned(),
            });
            assert_eq!(snap.session_epoch, 2);
            ws.push(json!({"type": "session.revoked"}));
        }

        assert!(wait_until(Duration::from_secs(2), || {
            !provider.terminations().is_empty()
        }));
        assert_eq!(provider.terminations()[0].0, REASON_LOGGED_OUT_OR_SWITCHED);
        ext.stop();

        assert_eq!(
            secret_store.get_token().unwrap().as_deref(),
            Some("tok-new")
        );
        assert_eq!(secret_store.get_config().unwrap().unwrap().revision, 2);
        let ep = coord.read_session_epoch().unwrap();
        assert_eq!(ep.epoch, 2);
        assert!(ep.signed_in && !ep.revoked);
        assert_eq!(ep.account.as_deref(), Some("ios@example.com"));
        clock.advance_ms(100);
    }
}

#[test]
fn server_switch_a_to_b_blocks_old_a_extension_late_401_and_config_writeback() {
    for late_is_401 in [true, false] {
        let ws = TestWsServer::start();
        let now_secs = 1_700_000_000u64;
        let now_ms = now_secs * 1000;
        let dir = TempDir::new(if late_is_401 {
            "switch-ext-401"
        } else {
            "switch-ext-cfg"
        });
        let data_dir = dir.0.join("dingo");
        fs::create_dir_all(&data_dir).unwrap();

        let (signing_a, _pk_a, key_a) = test_keypair(if late_is_401 { 81 } else { 83 });
        let (signing_b, _pk_b, key_b) = test_keypair(if late_is_401 { 82 } else { 84 });
        let url_a = ws.api_url.clone();
        let url_b = "https://beta-race.example";
        let op_a = parse_operator_pair(&url_a, &key_a).unwrap();
        let op_b = parse_operator_pair(url_b, &key_b).unwrap();

        let override_store = Arc::new(FileOperatorOverrideStore::new(
            data_dir.clone(),
            "net.xvv.dingo.ios",
        ));
        override_store
            .save(&PersistedOperatorOverride::new_with_source(
                &url_a,
                &key_a,
                PinSource::Manual,
            ))
            .unwrap();

        let keychain = SharedMemoryKeychain::default();
        let coord = SharedCoordinationStore::new(&data_dir);
        let clock = Arc::new(FakeClock::new(now_ms));

        let scope_a = StorageScope::new(
            "net.xvv.dingo.ios",
            &OperatorConfigState::Configured(op_a.clone()),
        );
        let state_a = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope_a));
        let mut pa = state_a.load().unwrap();
        pa.account = Some("alice@alpha.example".to_owned());
        pa.reporting = true;
        pa.min_revision = 1;
        let device_id_a = pa.device_id.clone();
        state_a.save(&pa).unwrap();
        let secrets_a: Arc<dyn SecretStore> = Arc::new(SharedKeychainSecretStore::new(
            scope_a,
            keychain.clone(),
        ));
        let rev1_a = sign_config(&signing_a, &device_id_a, 1, now_secs + 3600, "port: 7890\n");
        let rev3_a = sign_config(&signing_a, &device_id_a, 3, now_secs + 9000, "port: 7899\n");
        secrets_a.set_token("tok-a").unwrap();
        secrets_a.set_config(&to_verified(&rev1_a)).unwrap();

        let scope_b = StorageScope::new(
            "net.xvv.dingo.ios",
            &OperatorConfigState::Configured(op_b.clone()),
        );
        let state_b = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope_b));
        let pb = state_b.load().unwrap();
        let device_id_b = pb.device_id.clone();
        let secrets_b: Arc<dyn SecretStore> = Arc::new(SharedKeychainSecretStore::new(
            scope_b,
            keychain.clone(),
        ));
        let rev1_b = sign_config(&signing_b, &device_id_b, 1, now_secs + 7200, "port: 8890\n");

        coord
            .publish_session_epoch(
                &op_a.scope_fingerprint(),
                Some("alice@alpha.example"),
                true,
                false,
                now_ms,
            )
            .unwrap();

        let api = Arc::new(GatedRaceApi::new(LoginApiResponse {
            token: "tok-b".to_owned(),
            account: "bob@beta.example".to_owned(),
        }));
        api.set_config("tok-b", Ok(rev1_b));
        if late_is_401 {
            api.set_config("tok-a", Err(ApiError::Unauthorized("revoked".to_owned())));
        } else {
            api.set_config("tok-a", Ok(rev3_a));
        }
        let gate = FlightGate::new();
        api.set_gate("tok-a", Arc::clone(&gate));

        let provider = Arc::new(FakeProvider::default());
        let ext = TunnelControlEngine::new_with_deps(
            TunnelControlConfigInput {
                data_dir: data_dir.clone(),
                app_bundle_id: "net.xvv.dingo.ios.tunnel".to_owned(),
                default_server_url: None,
                default_server_key: None,
                product_version: None,
            },
            Arc::clone(&provider) as Arc<dyn TunnelProviderAdapter>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::new(SharedKeychainFactory {
                backend: keychain.clone(),
            }),
            Arc::clone(&clock) as Arc<dyn Clock>,
            race_timing(Duration::from_secs(30)),
        );
        ext.start(1, now_secs + 3600).unwrap();

        let host = Arc::new(FakeHost::default());
        let api_c = Arc::clone(&api);
        let host_c = Arc::clone(&host);
        let kc_c = keychain.clone();
        let clock_c = Arc::clone(&clock);
        let dd_c = data_dir.clone();
        let mgr = OperatorManager::new_with_extras(
            Arc::clone(&override_store) as Arc<dyn OperatorOverrideStore>,
            Arc::new(|| OperatorConfigState::Unconfigured("no default".to_owned())),
            Arc::new(move |op| {
                let scope = StorageScope::new("net.xvv.dingo.ios", &op);
                let ss = Arc::new(FileStateStore::new_scoped(dd_c.clone(), &scope));
                let ks: Arc<dyn SecretStore> =
                    Arc::new(SharedKeychainSecretStore::new(scope, kc_c.clone()));
                Arc::new(DingoService::new_with_options(
                    op,
                    Arc::clone(&api_c) as Arc<dyn ControlApi>,
                    Arc::clone(&host_c) as Arc<dyn HostBridge>,
                    ss,
                    ks,
                    Arc::clone(&clock_c) as Arc<dyn Clock>,
                    ServicePlatformPolicy::ios_app(),
                    Some(SharedCoordinationStore::new(&dd_c)),
                ))
            }),
            Arc::new(StubDiscovery),
            Arc::new(|| ProductInfo {
                version: "1.6.1".to_owned(),
                build: "42".to_owned(),
            }),
            Some(coord.clone()),
        );

        // 1. Old A extension enters `sync_now` and pauses in `get_config(tok-a)`.
        let ext_c = Arc::clone(&ext);
        let sync_thread = std::thread::spawn(move || ext_c.sync_now());
        assert!(gate.wait_entered(Duration::from_secs(2)));

        // 2. App switches A -> B and signs into B.
        let sw = mgr.handle_request(
            OperatorRequest::SetServer {
                url: url_b.to_owned(),
                public_key: key_b,
                source: PinSource::Manual,
            },
            RequestContext {
                request_id: 10,
                locale: Locale::En,
            },
        );
        let OperatorResponse::Snapshot { server, .. } = sw else {
            panic!("expected switch snapshot");
        };
        assert_eq!(server.server_url, url_b);

        let login_b = mgr.handle_request(
            OperatorRequest::Service(ClientRequest::Login {
                email: "bob@beta.example".to_owned(),
                password: "pw".to_owned(),
            }),
            RequestContext {
                request_id: 11,
                locale: Locale::En,
            },
        );
        let OperatorResponse::Snapshot {
            snapshot: snap_b, ..
        } = login_b
        else {
            panic!("expected B login snapshot");
        };
        assert_eq!(snap_b.account.as_deref(), Some("bob@beta.example"));
        let b_epoch = coord.read_session_epoch().unwrap();
        assert_eq!(b_epoch.scope_fingerprint, op_b.scope_fingerprint());
        assert!(b_epoch.signed_in && !b_epoch.revoked);

        // 3. Release old A extension's delayed 401 or rev 3 config.
        gate.release();
        let sync_err = sync_thread.join().unwrap().unwrap_err();
        assert!(sync_err.to_ascii_lowercase().contains("stale"));

        // 4. B's epoch, Keychain, and state must be untouched; A's Keychain stays wiped.
        assert_eq!(coord.read_session_epoch().unwrap(), b_epoch);
        assert_eq!(secrets_b.get_token().unwrap().as_deref(), Some("tok-b"));
        assert_eq!(secrets_b.get_config().unwrap().unwrap().yaml, "port: 8890\n");
        assert_eq!(state_b.load().unwrap().account.as_deref(), Some("bob@beta.example"));
        assert_eq!(secrets_a.get_token().unwrap(), None);
        assert_eq!(secrets_a.get_config().unwrap(), None);
        assert!(provider.reloads().is_empty());
        let terms = provider.terminations();
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0].0, REASON_LOGGED_OUT_OR_SWITCHED);

        ext.stop();
    }
}
