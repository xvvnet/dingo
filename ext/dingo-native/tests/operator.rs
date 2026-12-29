use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
use dingo_native::api::{ApiError, ControlApi};
use dingo_native::config::{
    OperatorConfigState, build_signing_message, decode_public_key, parse_operator_config,
    parse_operator_pair, resolve_default_operator_config, validate_api_url,
    verify_config_signature,
};
use dingo_native::host::HostBridge;
use dingo_native::i18n::Locale;
use dingo_native::operator::{
    OperatorManager, OperatorRequest, OperatorResponse, RequestContext, resolve_effective_operator,
};
use dingo_native::service::{Clock, DingoService};
use dingo_native::storage::{
    FileOperatorOverrideStore, MemoryOperatorOverrideStore, MemorySecretStore, MemoryStateStore,
    OperatorOverrideStore, PersistedOperatorOverride, PinSource, SecretStore, StorageScope,
};
use dingo_native::types::{
    ClientRequest, ConfigApiResponse, DiagnosticConnection, HostAction, HostRequest, HostResponse,
    LoginApiResponse, TrafficReport, TunnelState,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("dingo-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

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
    fn from_seed(seed: u8) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    fn public_key_b64(&self) -> String {
        STANDARD.encode(self.signing_key.verifying_key().as_bytes())
    }

    fn sign_config(&self, device_id: &str, revision: u64, expires_at: u64, yaml: &str) -> ConfigApiResponse {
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

#[derive(Default)]
struct LoginGate {
    state: Mutex<(bool, bool)>, // (entered, release)
    cv: Condvar,
}

impl LoginGate {
    fn wait_entered(&self) {
        let mut g = self.state.lock().unwrap();
        while !g.0 {
            g = self.cv.wait(g).unwrap();
        }
    }

    fn release(&self) {
        let mut g = self.state.lock().unwrap();
        g.1 = true;
        self.cv.notify_all();
    }

    fn enter_and_block(&self) {
        let mut g = self.state.lock().unwrap();
        g.0 = true;
        self.cv.notify_all();
        while !g.1 {
            g = self.cv.wait(g).unwrap();
        }
    }
}

struct MockApi {
    logins: Mutex<Vec<(String, String)>>,
    logouts: Mutex<Vec<(String, String)>>,
    fail_logout: AtomicBool,
    signers: Mutex<HashMap<String, TestSigner>>,
    login_gate: Mutex<Option<Arc<LoginGate>>>,
}

impl MockApi {
    fn new(signers: Vec<(&str, TestSigner)>) -> Self {
        let map = signers.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        Self {
            logins: Mutex::new(Vec::new()),
            logouts: Mutex::new(Vec::new()),
            fail_logout: AtomicBool::new(false),
            signers: Mutex::new(map),
            login_gate: Mutex::new(None),
        }
    }

    fn set_login_gate(&self, gate: Option<Arc<LoginGate>>) {
        *self.login_gate.lock().unwrap() = gate;
    }

    fn login_calls(&self) -> Vec<(String, String)> {
        self.logins.lock().unwrap().clone()
    }

    fn logout_calls(&self) -> Vec<(String, String)> {
        self.logouts.lock().unwrap().clone()
    }
}

impl ControlApi for MockApi {
    fn login(
        &self,
        api_url: &str,
        email: &str,
        _password: &str,
        _device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        let gate = self.login_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.enter_and_block();
        }
        self.logins
            .lock()
            .unwrap()
            .push((api_url.to_owned(), email.to_owned()));
        Ok(LoginApiResponse {
            token: format!("tok-{api_url}-{email}"),
            account: email.to_owned(),
        })
    }

    fn get_config(&self, api_url: &str, _token: &str) -> Result<ConfigApiResponse, ApiError> {
        let signers = self.signers.lock().unwrap();
        let signer = signers.get(api_url).expect("signer for api_url");
        Ok(signer.sign_config("dev", 1, 2_000_000_000, "mixed-port: 7890\n"))
    }

    fn post_report(&self, _api_url: &str, _token: &str, _report: &TrafficReport) -> Result<(), ApiError> {
        Ok(())
    }

    fn post_diagnostics(
        &self,
        _api_url: &str,
        _token: &str,
        _connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        Ok(())
    }

    fn logout(&self, api_url: &str, token: &str) -> Result<(), ApiError> {
        self.logouts
            .lock()
            .unwrap()
            .push((api_url.to_owned(), token.to_owned()));
        if self.fail_logout.load(Ordering::SeqCst) {
            return Err(ApiError::Network("offline".to_owned()));
        }
        Ok(())
    }
}

struct MockHost {
    state: Mutex<TunnelState>,
    disconnects: AtomicUsize,
    status_gate: Mutex<Option<Arc<LoginGate>>>,
}

impl Default for MockHost {
    fn default() -> Self {
        Self {
            state: Mutex::new(TunnelState::Disconnected),
            disconnects: AtomicUsize::new(0),
            status_gate: Mutex::new(None),
        }
    }
}

impl MockHost {
    fn set_connected(&self) {
        *self.state.lock().unwrap() = TunnelState::Connected;
    }

    fn disconnect_count(&self) -> usize {
        self.disconnects.load(Ordering::SeqCst)
    }
}

impl HostBridge for MockHost {
    fn request(&self, req: &HostRequest) -> HostResponse {
        match req.action {
            HostAction::Traffic => HostResponse {
                state: *self.state.lock().unwrap(),
                connected_at: Some(1_700_000_000_000),
                downloaded: 123,
                sampled_at: Some(500),
                ..HostResponse::default()
            },
            HostAction::Status => {
                let gate = self.status_gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    gate.enter_and_block();
                }
                let st = *self.state.lock().unwrap();
                HostResponse {
                    request_id: 999, // The host id belongs to a different request sequence.
                    state: st,
                    connected_at: (st == TunnelState::Connected).then_some(1_700_000_000_000),
                    revision: if st == TunnelState::Connected { 1 } else { 0 },
                    ..HostResponse::default()
                }
            }
            HostAction::Connect => {
                *self.state.lock().unwrap() = TunnelState::Connected;
                HostResponse {
                    state: TunnelState::Connected,
                    connected_at: Some(1_700_000_000_000),
                    revision: req.revision.unwrap_or(1),
                    ..HostResponse::default()
                }
            }
            HostAction::Disconnect => {
                self.disconnects.fetch_add(1, Ordering::SeqCst);
                *self.state.lock().unwrap() = TunnelState::Disconnected;
                HostResponse {
                    state: TunnelState::Disconnected,
                    ..HostResponse::default()
                }
            }
            HostAction::Reload => HostResponse::default(),
            HostAction::Probe => HostResponse::default(),
        }
    }
}

struct CountingOverrideStore {
    inner: MemoryOperatorOverrideStore,
    saves: AtomicUsize,
    clears: AtomicUsize,
    fail_save: AtomicBool,
    fail_clear: AtomicBool,
}

impl CountingOverrideStore {
    fn new(initial: Option<PersistedOperatorOverride>) -> Self {
        Self {
            inner: MemoryOperatorOverrideStore::new(initial),
            saves: AtomicUsize::new(0),
            clears: AtomicUsize::new(0),
            fail_save: AtomicBool::new(false),
            fail_clear: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> Option<PersistedOperatorOverride> {
        self.inner.snapshot()
    }
}

impl OperatorOverrideStore for CountingOverrideStore {
    fn load(&self) -> Result<Option<PersistedOperatorOverride>, String> {
        self.inner.load()
    }

    fn save(&self, override_cfg: &PersistedOperatorOverride) -> Result<(), String> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        if self.fail_save.load(Ordering::SeqCst) {
            return Err("disk full".to_owned());
        }
        self.inner.save(override_cfg)
    }

    fn clear(&self) -> Result<(), String> {
        self.clears.fetch_add(1, Ordering::SeqCst);
        if self.fail_clear.load(Ordering::SeqCst) {
            return Err("permission denied".to_owned());
        }
        self.inner.clear()
    }
}

struct Harness {
    manager: OperatorManager,
    override_store: Arc<CountingOverrideStore>,
    api: Arc<MockApi>,
    host: Arc<MockHost>,
    default_state: Arc<Mutex<OperatorConfigState>>,
    built_services: Arc<Mutex<Vec<Weak<DingoService>>>>,
    build_count: Arc<AtomicUsize>,
    secret_stores: Arc<Mutex<HashMap<String, Arc<MemorySecretStore>>>>,
}

impl Harness {
    fn new(
        initial_override: Option<PersistedOperatorOverride>,
        default_state: OperatorConfigState,
        signers: Vec<(&str, TestSigner)>,
    ) -> Self {
        let override_store = Arc::new(CountingOverrideStore::new(initial_override));
        let api = Arc::new(MockApi::new(signers));
        let host = Arc::new(MockHost::default());
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let default_state = Arc::new(Mutex::new(default_state));
        let built_services = Arc::new(Mutex::new(Vec::new()));
        let build_count = Arc::new(AtomicUsize::new(0));
        let secret_stores: Arc<Mutex<HashMap<String, Arc<MemorySecretStore>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let state_stores: Arc<Mutex<HashMap<String, Arc<MemoryStateStore>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let dp = Arc::clone(&default_state);
        let api_c = Arc::clone(&api);
        let host_c = Arc::clone(&host);
        let built_c = Arc::clone(&built_services);
        let count_c = Arc::clone(&build_count);
        let secrets_c = Arc::clone(&secret_stores);
        let states_c = Arc::clone(&state_stores);

        let manager = OperatorManager::new(
            override_store.clone(),
            Arc::new(move || dp.lock().unwrap().clone()),
            Arc::new(move |op| {
                count_c.fetch_add(1, Ordering::SeqCst);
                let scope = StorageScope::new("net.xvv.dingo.test", &op);
                let key = scope.keychain_service();
                let st_store = states_c
                    .lock()
                    .unwrap()
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(MemoryStateStore::default()))
                    .clone();
                let sec_store = secrets_c
                    .lock()
                    .unwrap()
                    .entry(key)
                    .or_insert_with(|| Arc::new(MemorySecretStore::new()))
                    .clone();
                let svc = Arc::new(DingoService::new(
                    op,
                    api_c.clone(),
                    host_c.clone(),
                    st_store,
                    sec_store,
                    clock.clone(),
                ));
                built_c.lock().unwrap().push(Arc::downgrade(&svc));
                svc
            }),
        );

        Self {
            manager,
            override_store,
            api,
            host,
            default_state,
            built_services,
            build_count,
            secret_stores,
        }
    }

    fn req(&self, body: Value) -> Value {
        let raw = self.manager.handle_request_json(&body.to_string());
        serde_json::from_str(&raw).expect("valid JSON response")
    }

    fn secret_for(&self, op: &OperatorConfigState) -> Option<Arc<MemorySecretStore>> {
        let scope = StorageScope::new("net.xvv.dingo.test", op);
        self.secret_stores
            .lock()
            .unwrap()
            .get(&scope.keychain_service())
            .cloned()
    }
}

fn assert_meta(
    resp: &Value,
    url: &str,
    key: &str,
    has_default: bool,
    is_custom: bool,
) {
    assert_eq!(resp.get("serverUrl").and_then(Value::as_str), Some(url), "resp={resp}");
    assert_eq!(resp.get("serverKey").and_then(Value::as_str), Some(key), "resp={resp}");
    assert_eq!(
        resp.get("hasDefaultServer").and_then(Value::as_bool),
        Some(has_default),
        "resp={resp}"
    );
    assert_eq!(
        resp.get("isCustomServer").and_then(Value::as_bool),
        Some(is_custom),
        "resp={resp}"
    );
}

#[test]
fn validates_urls_and_rejects_weak_ed25519_keys_at_every_entry() {
    let valid_signer = TestSigner::from_seed(7);
    let valid_b64 = valid_signer.public_key_b64();
    let valid_bytes = *valid_signer.signing_key.verifying_key().as_bytes();

    // Valid URLs & normalization
    assert_eq!(
        validate_api_url("  https://API.EXAMPLE.COM:443  ").unwrap(),
        "https://api.example.com"
    );
    assert_eq!(
        validate_api_url("https://api.example.com/dingo").unwrap(),
        "https://api.example.com/dingo"
    );
    assert!(validate_api_url("http://127.0.0.1:8787").is_ok());
    assert!(validate_api_url("http://localhost:8787").is_ok());
    assert!(validate_api_url("http://[::1]:8787").is_ok());

    // Rejected URLs
    let long_url = format!("https://example.com/{}", "a".repeat(2050));
    for bad in [
        "",
        "   ",
        "https://api.example.com/",
        "https://api.example.com/dingo/",
        "http://api.example.com",
        "http://0.0.0.0:8787",
        "http://[::ffff:127.0.0.1]:8787",
        "ftp://api.example.com",
        "https://user:pass@api.example.com",
        "https://user@api.example.com",
        "https://@api.example.com",
        "https://api.example.com?x=1",
        "https://api.example.com#frag",
        "https://api.ex\nample.com",
        "https://api.ex\tample.com",
        long_url.as_str(),
    ] {
        assert!(validate_api_url(bad).is_err(), "expected error for {bad:?}");
    }

    // Valid key
    assert_eq!(decode_public_key(&valid_b64).unwrap(), valid_bytes);

    // Base64 format rejections (unpadded, URL-safe, wrong length)
    let unpadded = STANDARD_NO_PAD.encode(valid_bytes);
    assert!(decode_public_key(&unpadded).is_err());
    assert!(decode_public_key("not-base64!").is_err());
    assert!(decode_public_key(&STANDARD.encode([1u8; 31])).is_err());
    assert!(decode_public_key(&STANDARD.encode([1u8; 33])).is_err());

    // Construct a URL-safe base64 string containing '-' or '_'
    let url_safe_bad = "-------------------------------------------=";
    assert!(decode_public_key(url_safe_bad).is_err());
    let _ = URL_SAFE;

    // Weak / small-order Ed25519 points MUST be rejected
    let identity = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let order4_zero = [0u8; 32];
    let mut order2 = [0xffu8; 32];
    order2[0] = 0xec;
    order2[31] = 0x7f;

    let dummy_sig = STANDARD.encode([0u8; 64]);
    for weak in [identity, order4_zero, order2] {
        let b64 = STANDARD.encode(weak);
        let err = decode_public_key(&b64).expect_err("weak key must be rejected");
        assert!(err.contains("weak"), "unexpected err: {err}");
        assert!(parse_operator_pair("https://api.example.com", &b64).is_err());
        assert!(!parse_operator_config(Some("https://api.example.com"), Some(&b64)).is_configured());
        let sig_err = verify_config_signature(&weak, "dev", 1, 2_000_000_000, "x: 1", &dummy_sig)
            .expect_err("weak key must be rejected in verify_config_signature");
        assert!(sig_err.contains("weak"), "unexpected sig_err: {sig_err}");
    }

    // Build/runtime defaults resolve strictly as pairs (never mix runtime URL with build key)
    let other_b64 = TestSigner::from_seed(9).public_key_b64();
    let mixed = resolve_default_operator_config(
        Some("https://rt.example.com"),
        None,
        Some("https://build.example.com"),
        Some(&valid_b64),
    );
    assert!(matches!(mixed, OperatorConfigState::Misconfigured(_)));

    let rt_pair = resolve_default_operator_config(
        Some("https://rt.example.com"),
        Some(&other_b64),
        Some("https://build.example.com"),
        Some(&valid_b64),
    );
    assert_eq!(rt_pair.as_configured().unwrap().api_url, "https://rt.example.com");

    let build_pair = resolve_default_operator_config(
        None,
        Some("   "),
        Some("https://build.example.com"),
        Some(&valid_b64),
    );
    assert_eq!(build_pair.as_configured().unwrap().api_url, "https://build.example.com");
}

#[test]
fn file_override_store_is_atomic_isolated_and_rejects_corrupt_or_symlink() {
    let dir = TempDir::new("override-store");
    let store_a = FileOperatorOverrideStore::new(dir.path.clone(), "net.xvv.dingo.a");
    let store_b = FileOperatorOverrideStore::new(dir.path.clone(), "net.xvv.dingo.b");
    assert_ne!(store_a.path(), store_b.path());
    assert!(!store_a.path().starts_with(dir.path.join("scopes")));

    assert_eq!(store_a.load().unwrap(), None);
    let key = TestSigner::from_seed(1).public_key_b64();
    let ov = PersistedOperatorOverride::new("https://a.example.com", &key);
    store_a.save(&ov).unwrap();
    assert_eq!(store_a.load().unwrap(), Some(ov.clone()));
    assert_eq!(store_b.load().unwrap(), None);

    // No stray temporary files and strict 0600 permissions on unix.
    let entries: Vec<_> = fs::read_dir(&dir.path)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected files: {entries:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(store_a.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Reject unknown fields, unsupported version, malformed JSON, oversized file.
    fs::write(store_a.path(), r#"{"version":1,"url":"https://a.example.com","publicKey":"x","extra":1}"#).unwrap();
    assert!(store_a.load().is_err());

    fs::write(store_a.path(), r#"{"version":2,"url":"https://a.example.com","publicKey":"x"}"#).unwrap();
    assert!(store_a.load().is_err());

    fs::write(store_a.path(), "{broken").unwrap();
    assert!(store_a.load().is_err());

    fs::write(store_a.path(), "a".repeat(9000)).unwrap();
    assert!(store_a.load().is_err());

    store_a.clear().unwrap();
    store_a.clear().unwrap(); // idempotent
    assert_eq!(store_a.load().unwrap(), None);

    // Reject symlink (both valid and dangling).
    #[cfg(unix)]
    {
        let target = dir.path.join("real.json");
        fs::write(&target, serde_json::to_vec(&ov).unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, store_a.path()).unwrap();
        assert!(store_a.load().is_err());
        fs::remove_file(&target).unwrap();
        assert!(store_a.load().is_err());
    }
}

#[test]
fn priority_and_corrupt_override_do_not_silently_fallback() {
    let key_def = TestSigner::from_seed(10).public_key_b64();
    let key_ov = TestSigner::from_seed(11).public_key_b64();
    let default_state = parse_operator_config(Some("https://def.example.com"), Some(&key_def));

    // None -> default
    let r = resolve_effective_operator(Ok(None), default_state.clone());
    assert_eq!(r.meta.server_url, "https://def.example.com");
    assert!(r.meta.has_default_server);
    assert!(!r.meta.is_custom_server);

    // Valid override -> override wins
    let r = resolve_effective_operator(
        Ok(Some(PersistedOperatorOverride::new("https://ov.example.com", &key_ov))),
        default_state.clone(),
    );
    assert_eq!(r.meta.server_url, "https://ov.example.com");
    assert!(r.meta.has_default_server);
    assert!(r.meta.is_custom_server);

    // Weak key in persisted override -> Misconfigured, NO silent fallback to default
    let weak_b64 = STANDARD.encode([0u8; 32]);
    let h = Harness::new(
        Some(PersistedOperatorOverride::new("https://ov.example.com", &weak_b64)),
        default_state.clone(),
        vec![("https://def.example.com", TestSigner::from_seed(10))],
    );
    let resp_en = h.req(json!({"action": "status", "locale": "en"}));
    assert_eq!(resp_en["configured"], false);
    assert_meta(&resp_en, "", "", true, true);
    let err_en = resp_en["error"].as_str().unwrap();
    assert!(err_en.contains("Saved server configuration is invalid"));
    assert!(!err_en.contains("DINGO_"));

    let resp_zh = h.req(json!({"action": "status", "locale": "zh-CN"}));
    let err_zh = resp_zh["error"].as_str().unwrap();
    assert!(err_zh.contains("已保存的服务器配置无效"), "err_zh={err_zh}");
    assert!(err_zh.contains("弱密钥"), "err_zh={err_zh}");

    // resetServer recovers from corrupt override back to default
    let reset = h.req(json!({"action": "resetServer"}));
    assert_eq!(reset["configured"], true);
    assert_eq!(reset["error"], Value::Null);
    assert_meta(&reset, "https://def.example.com", &key_def, true, false);
    assert_eq!(h.override_store.snapshot(), None);
}

#[test]
fn invalid_set_server_and_storage_failures_preserve_active_session_with_bilingual_errors() {
    let signer_a = TestSigner::from_seed(1);
    let signer_b = TestSigner::from_seed(2);
    let key_a = signer_a.public_key_b64();
    let key_b = signer_b.public_key_b64();
    let url_a = "https://a.example.com";
    let url_b = "https://b.example.com";

    let h = Harness::new(
        Some(PersistedOperatorOverride::new(url_a, &key_a)),
        OperatorConfigState::Unconfigured("none".to_owned()),
        vec![(url_a, signer_a), (url_b, signer_b)],
    );

    let login = h.req(json!({"action": "login", "email": "alice@example.com", "password": "pw"}));
    assert_eq!(login["account"], "alice@example.com");
    h.host.set_connected();
    assert_eq!(h.req(json!({"action": "status"}))["state"], "connected");

    // Non-string payload
    let bad_type = h.req(json!({"action": "setServer", "url": 123, "publicKey": key_b, "locale": "zh"}));
    assert_eq!(bad_type["error"], "服务器地址和公钥必须为字符串。");
    assert_eq!(bad_type["account"], "alice@example.com");
    assert_meta(&bad_type, url_a, &key_a, false, true);

    // Non-HTTPS URL
    let bad_url = h.req(json!({"action": "setServer", "url": "http://b.example.com", "publicKey": key_b, "locale": "zh"}));
    assert!(bad_url["error"].as_str().unwrap().contains("HTTPS"));
    assert!(!bad_url["error"].as_str().unwrap().contains("DINGO_API_URL"));

    // Weak key
    let weak_b64 = STANDARD.encode([1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let bad_key = h.req(json!({"action": "setServer", "url": url_b, "publicKey": weak_b64, "locale": "en"}));
    assert_eq!(bad_key["error"], "Server public key is weak and cannot be trusted.");

    // Save failure preserves session & tunnel
    h.override_store.fail_save.store(true, Ordering::SeqCst);
    let save_err = h.req(json!({"action": "setServer", "url": url_b, "publicKey": key_b, "locale": "zh"}));
    assert_eq!(save_err["error"], "保存服务器配置失败。");
    assert_eq!(save_err["account"], "alice@example.com");
    assert_eq!(save_err["state"], "connected");
    h.override_store.fail_save.store(false, Ordering::SeqCst);

    // Clear failure preserves session & tunnel
    h.override_store.fail_clear.store(true, Ordering::SeqCst);
    let clear_err = h.req(json!({"action": "resetServer", "locale": "zh"}));
    assert_eq!(clear_err["error"], "重置服务器配置失败。");
    assert_eq!(clear_err["account"], "alice@example.com");
    h.override_store.fail_clear.store(false, Ordering::SeqCst);

    assert_eq!(h.api.logout_calls().len(), 0);
    assert_eq!(h.host.disconnect_count(), 0);
    assert_eq!(h.build_count.load(Ordering::SeqCst), 1);

    // Invalid JSON still includes server metadata
    let raw = h.manager.handle_request_json("{not-json");
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_meta(&parsed, url_a, &key_a, false, true);
    assert!(parsed["error"].as_str().is_some());
}

#[test]
fn switching_logs_out_synchronously_disconnects_wipes_creds_and_drops_retired_service() {
    let signer_a = TestSigner::from_seed(1);
    let signer_b = TestSigner::from_seed(2);
    let key_a = signer_a.public_key_b64();
    let key_b = signer_b.public_key_b64();
    let url_a = "https://a.example.com";
    let url_b = "https://b.example.com";
    let op_a = parse_operator_config(Some(url_a), Some(&key_a));

    let h = Harness::new(
        None,
        op_a.clone(),
        vec![(url_a, signer_a), (url_b, signer_b)],
    );

    let login = h.req(json!({"action": "login", "email": "alice@a.test", "password": "pw"}));
    assert_eq!(login["account"], "alice@a.test");
    assert_meta(&login, url_a, &key_a, true, false);
    h.host.set_connected();
    assert_eq!(h.req(json!({"action": "status"}))["state"], "connected");

    let sample = h.manager.traffic(9).unwrap();
    assert_eq!(sample.sampled_at, Some(500));
    assert_eq!(sample.downloaded, 123);

    let sec_a = h.secret_for(&op_a).unwrap();
    assert!(sec_a.get_token().unwrap().is_some());
    let weak_a = h.built_services.lock().unwrap()[0].clone();
    assert!(weak_a.upgrade().is_some());

    // Switch to B using uppercase/default-port URL and padded key whitespace
    let switched = h.req(json!({
        "action": "setServer",
        "url": "https://B.EXAMPLE.COM:443",
        "publicKey": format!("  {key_b}  "),
    }));
    assert_eq!(switched["configured"], true);
    assert_eq!(switched["account"], Value::Null);
    assert_eq!(switched["state"], "disconnected");
    assert_eq!(switched["error"], Value::Null);
    assert_meta(&switched, url_b, &key_b, true, true);
    assert!(h.manager.traffic(10).is_none());

    // Override persisted in normalized form
    assert_eq!(
        h.override_store.snapshot(),
        Some(PersistedOperatorOverride::new(url_b, &key_b))
    );
    // Prior session logged out synchronously, tunnel disconnected, scoped secret wiped, Arc dropped
    assert_eq!(
        h.api.logout_calls(),
        vec![(url_a.to_owned(), format!("tok-{url_a}-alice@a.test"))]
    );
    assert_eq!(h.host.disconnect_count(), 1);
    assert_eq!(sec_a.get_token().unwrap(), None);
    assert!(weak_a.upgrade().is_none(), "retired service must be dropped");

    // Login on B, then fail logout on B during resetServer -> offline warning surfaced, B still wiped
    let login_b = h.req(json!({"action": "login", "email": "bob@b.test", "password": "pw"}));
    assert_eq!(login_b["account"], "bob@b.test");
    let weak_b = h.built_services.lock().unwrap()[1].clone();
    h.api.fail_logout.store(true, Ordering::SeqCst);

    let reset = h.req(json!({"action": "resetServer", "locale": "zh"}));
    assert_eq!(reset["configured"], true);
    assert_eq!(reset["account"], Value::Null);
    assert_meta(&reset, url_a, &key_a, true, false);
    assert!(
        reset["error"].as_str().unwrap().contains("已在本地退出登录"),
        "reset={reset}"
    );
    assert!(weak_b.upgrade().is_none(), "retired service B must be dropped");
    assert_eq!(h.override_store.snapshot(), None);

    // Resetting when default is removed goes to Unconfigured cleanly
    *h.default_state.lock().unwrap() = OperatorConfigState::Unconfigured("none".to_owned());
    let set_again = h.req(json!({"action": "setServer", "url": url_b, "publicKey": key_b}));
    assert_meta(&set_again, url_b, &key_b, false, true);
    let reset_none = h.req(json!({"action": "resetServer"}));
    assert_eq!(reset_none["configured"], false);
    assert_meta(&reset_none, "", "", false, false);
}

#[test]
fn same_server_set_and_reset_are_idempotent() {
    let signer_a = TestSigner::from_seed(3);
    let key_a = signer_a.public_key_b64();
    let url_a = "https://a.example.com";
    let op_a = parse_operator_config(Some(url_a), Some(&key_a));

    let h = Harness::new(None, op_a, vec![(url_a, signer_a)]);
    h.req(json!({"action": "login", "email": "alice@a.test", "password": "pw"}));
    h.host.set_connected();
    assert_eq!(h.req(json!({"action": "status"}))["state"], "connected");
    let weak_a = h.built_services.lock().unwrap()[0].clone();

    // setServer with same URL/key as default -> persists override (isCustomServer=true), NO logout/disconnect/rebuild
    let r1 = h.req(json!({"action": "setServer", "url": "https://A.EXAMPLE.COM:443", "publicKey": key_a}));
    assert_meta(&r1, url_a, &key_a, true, true);
    assert_eq!(r1["account"], "alice@a.test");
    assert_eq!(r1["state"], "connected");
    assert_eq!(h.override_store.saves.load(Ordering::SeqCst), 1);
    assert_eq!(h.build_count.load(Ordering::SeqCst), 1);

    // Repeating setServer on already-custom same server -> does not even save again
    let r2 = h.req(json!({"action": "setServer", "url": url_a, "publicKey": key_a}));
    assert_meta(&r2, url_a, &key_a, true, true);
    assert_eq!(h.override_store.saves.load(Ordering::SeqCst), 1);
    assert_eq!(h.build_count.load(Ordering::SeqCst), 1);

    // resetServer when override equals default -> clears override, NO logout/disconnect/rebuild
    let r3 = h.req(json!({"action": "resetServer"}));
    assert_meta(&r3, url_a, &key_a, true, false);
    assert_eq!(r3["account"], "alice@a.test");
    assert_eq!(r3["state"], "connected");
    assert_eq!(h.override_store.snapshot(), None);
    assert_eq!(h.build_count.load(Ordering::SeqCst), 1);
    assert_eq!(h.api.logout_calls().len(), 0);
    assert_eq!(h.host.disconnect_count(), 0);
    assert!(weak_a.upgrade().is_some());
}

#[test]
fn typed_requests_and_json_share_the_active_service_and_pin() {
    let signer = TestSigner::from_seed(8);
    let key = signer.public_key_b64();
    let url = "https://a.example.com";
    let h = Harness::new(
        None,
        OperatorConfigState::Unconfigured("none".to_owned()),
        vec![(url, signer)],
    );
    let request = |action, request_id| {
        let ctx = RequestContext {
            request_id,
            locale: Locale::En,
        };
        let OperatorResponse::Snapshot { snapshot, server } = h.manager.handle_request(action, ctx)
        else {
            panic!("expected a control snapshot");
        };
        assert_eq!(snapshot.request_id, request_id);
        (snapshot, server)
    };
    let (_, server) = request(
        OperatorRequest::SetServer {
            url: url.into(),
            public_key: key.clone(),
            source: PinSource::Link,
        },
        1,
    );
    assert_eq!(server.server_key, key);
    assert_eq!(h.override_store.snapshot().unwrap().pinned_by, PinSource::Link);
    let (login, _) = request(
        OperatorRequest::Service(ClientRequest::Login {
            email: "alice@a.test".into(),
            password: "pw".into(),
        }),
        2,
    );
    assert_eq!(login.account.as_deref(), Some("alice@a.test"));
    let status = h.req(json!({"action": "status", "requestId": 3}));
    assert_eq!(status["requestId"], 3);
    assert_eq!(status["account"], "alice@a.test");
    assert_meta(&status, url, &key, false, true);
    let (reset, server) = request(OperatorRequest::ResetServer, 4);
    assert!(!reset.configured);
    assert!(server.server_url.is_empty());
    assert!(h.override_store.snapshot().is_none());
}

#[test]
fn stale_requests_suppressed_and_concurrent_login_never_leaks_across_switch() {
    let signer_a = TestSigner::from_seed(4);
    let signer_b = TestSigner::from_seed(5);
    let key_a = signer_a.public_key_b64();
    let key_b = signer_b.public_key_b64();
    let url_a = "https://a.example.com";
    let url_b = "https://b.example.com";
    let op_a = parse_operator_config(Some(url_a), Some(&key_a));

    let h = Arc::new(Harness::new(
        Some(PersistedOperatorOverride::new(url_a, &key_a)),
        OperatorConfigState::Unconfigured("none".to_owned()),
        vec![(url_a, signer_a), (url_b, signer_b)],
    ));
    let initial = h.req(json!({"action": "status", "requestId": 40}));
    assert_eq!(initial["requestId"], 40);
    let weak_a = h.built_services.lock().unwrap()[0].clone();

    let gate = Arc::new(LoginGate::default());
    h.api.set_login_gate(Some(Arc::clone(&gate)));

    // T1: slow login on A
    let h1 = Arc::clone(&h);
    let t1 = thread::spawn(move || {
        h1.req(json!({
            "action": "login",
            "requestId": 41,
            "email": "alice@a.test",
            "password": "pw",
            "locale": "zh"
        }))
    });
    gate.wait_entered();

    // T2: concurrent setServer(B) — enters switching state and waits for T1 to finish
    let h2 = Arc::clone(&h);
    let key_b_c = key_b.clone();
    let t2 = thread::spawn(move || {
        h2.req(json!({
            "action": "setServer",
            "requestId": 42,
            "url": url_b,
            "publicKey": key_b_c
        }))
    });

    // Wait until T2 has persisted B and entered switching mode
    let deadline = Instant::now() + Duration::from_secs(3);
    while h.override_store.snapshot().is_none()
        || h.override_store.snapshot().unwrap().url != url_b
    {
        assert!(Instant::now() < deadline, "timed out waiting for switch save");
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(25));

    // T3: login arriving mid-switch MUST be rejected immediately and never hit api.login
    let t3_resp = h.req(json!({
        "action": "login",
        "requestId": 43,
        "email": "leaked@example.com",
        "password": "secret",
        "locale": "en"
    }));
    assert_eq!(t3_resp["requestId"], 43);
    assert_eq!(t3_resp["errorKind"], "staleSession");
    assert_eq!(
        t3_resp["error"],
        "Server configuration switch is currently in progress; please retry."
    );

    // T4: status arriving mid-switch returns immediately without error
    let t4_resp = h.manager.handle_request(
        OperatorRequest::Service(ClientRequest::Status),
        RequestContext {
            request_id: 44,
            locale: Locale::Zh,
        },
    );
    let OperatorResponse::Snapshot { snapshot, server } = t4_resp else {
        panic!("expected a cached snapshot");
    };
    assert_eq!(server.server_url, url_a);
    assert_eq!(snapshot.request_id, 44);
    assert_eq!(snapshot.error, None);
    assert_eq!(snapshot.error_kind, None);
    assert_eq!(h.req(json!({"action": "status"}))["requestId"], 0);

    // Release T1 so switch completes
    gate.release();
    h.api.set_login_gate(None);

    let t2_resp = t2.join().unwrap();
    let t1_resp = t1.join().unwrap();

    // Switch succeeded cleanly and dropped A
    assert_eq!(t2_resp["requestId"], 42);
    assert_meta(&t2_resp, url_b, &key_b, false, true);
    assert_eq!(t2_resp["account"], Value::Null);
    assert!(weak_a.upgrade().is_none(), "retired service A must be dropped");

    // T1's token on A was logged out synchronously by T2
    assert_eq!(
        h.api.logout_calls(),
        vec![(url_a.to_owned(), format!("tok-{url_a}-alice@a.test"))]
    );
    assert_eq!(h.secret_for(&op_a).unwrap().get_token().unwrap(), None);

    // T3's credentials were NEVER sent to A or B
    let logins = h.api.login_calls();
    assert_eq!(logins, vec![(url_a.to_owned(), "alice@a.test".to_owned())]);

    // T1's late response reflects B (no stale A account) + localized stale error
    assert_eq!(t1_resp["requestId"], 41);
    assert_eq!(t1_resp["errorKind"], "staleSession");
    assert_meta(&t1_resp, url_b, &key_b, false, true);
    assert_eq!(t1_resp["account"], Value::Null);
    assert_eq!(
        t1_resp["error"],
        "请求执行期间服务器配置已更改，请重试。"
    );

    // Also test stale passive status: returns new server metadata with NO error
    let status_gate = Arc::new(LoginGate::default());
    *h.host.status_gate.lock().unwrap() = Some(Arc::clone(&status_gate));
    let h5 = Arc::clone(&h);
    let t5 = thread::spawn(move || h5.req(json!({"action": "status", "requestId": 45})));
    status_gate.wait_entered();

    let h6 = Arc::clone(&h);
    let t6 = thread::spawn(move || h6.req(json!({"action": "resetServer", "requestId": 46})));
    thread::sleep(Duration::from_millis(25));
    status_gate.release();

    assert_eq!(t6.join().unwrap()["requestId"], 46);
    let t5_resp = t5.join().unwrap();
    assert_eq!(t5_resp["requestId"], 45);
    assert_meta(&t5_resp, "", "", false, false);
    assert_eq!(t5_resp["error"], Value::Null);
}

#[test]
fn concurrent_cold_init_builds_service_once() {
    let signer = TestSigner::from_seed(8);
    let key = signer.public_key_b64();
    let h = Arc::new(Harness::new(
        Some(PersistedOperatorOverride::new("https://a.example.com", &key)),
        OperatorConfigState::Unconfigured("none".to_owned()),
        vec![("https://a.example.com", signer)],
    ));
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let hc = Arc::clone(&h);
        let bc = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bc.wait();
            hc.req(json!({"action": "status"}))
        }));
    }
    for handle in handles {
        let resp = handle.join().unwrap();
        assert_eq!(resp["configured"], true);
    }
    assert_eq!(h.build_count.load(Ordering::SeqCst), 1);
}
