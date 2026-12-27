use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener as AsyncTcpListener;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use dingo_core::api::{ApiError, ControlApi, ServiceDiscovery, UreqApiClient};
use dingo_core::config::{
    OperatorConfig, OperatorConfigState, PinDecision, build_signing_message, evaluate_pin_decision,
    parse_operator_pair,
};
use dingo_core::coordination::{SharedCoordinationStore, WS_LEASE_TTL_MS};
use dingo_core::host::HostBridge;
use dingo_core::operator::{OperatorManager, OperatorRequest, OperatorResponse, RequestContext};
use dingo_core::service::realtime::RealtimeConfig;
use dingo_core::service::{Clock, DingoService, ServicePlatformPolicy};
use dingo_core::storage::{
    FileOperatorOverrideStore, FileStateStore, KeychainBackend, MemoryOperatorOverrideStore,
    OperatorOverrideStore, PersistedOperatorOverride, PinSource, SecretStore,
    SharedKeychainSecretStore, StateStore, StorageScope,
};
use dingo_core::types::{
    ClientRequest, ConfigApiResponse, ControlErrorKind, DiagnosticConnection, FlowRow, HostAction,
    HostRequest, HostResponse, Hour, LoginApiResponse, TrafficReport, TunnelState, VerifiedConfig,
    Snapshot,
};
use dingo_core::ProductInfo;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("dingo-core-it-{prefix}-{}", Uuid::new_v4()));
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

fn start_one_shot_http_server(
    status_line: &'static str,
    extra_headers: &'static str,
    body: String,
) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_headers);

    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                        if trimmed.is_empty() {
                            break;
                        }
                        lines.push(trimmed);
                    }
                }
            }
            *seen_clone.lock().unwrap() = lines;
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), seen_headers, handle)
}

#[test]
fn discovery_sends_no_credentials_validates_key_and_rejects_redirects_and_bad_payloads() {
    let (_signing, _pub_bytes, valid_key) = test_keypair(7);
    let client = UreqApiClient::new();

    // 1. Valid GET /v1/service with trailing slash on input URL.
    let (base_url, headers, th) = start_one_shot_http_server(
        "200 OK",
        "",
        json!({"publicKey": valid_key}).to_string(),
    );
    let found = client
        .discover_service(&format!("{base_url}/"))
        .expect("discovery should succeed");
    th.join().unwrap();
    assert_eq!(found.url, base_url);
    assert_eq!(found.key, valid_key);

    let req_lines = headers.lock().unwrap();
    assert!(
        req_lines.first().is_some_and(|l| l.starts_with("GET /v1/service HTTP/")),
        "unexpected request line: {req_lines:?}"
    );
    // Security invariant: ZERO credentials or cookies sent before trust.
    for line in req_lines.iter() {
        let lower = line.to_ascii_lowercase();
        assert!(!lower.starts_with("authorization:"), "sent auth before trust: {line}");
        assert!(!lower.starts_with("cookie:"), "sent cookie before trust: {line}");
    }

    // 2. Reject 302 redirect (never follow redirect to another host).
    let (redir_url, _h, th) = start_one_shot_http_server(
        "302 Found",
        "Location: https://attacker.example/v1/service\r\n",
        String::new(),
    );
    let err = client.discover_service(&redir_url).unwrap_err();
    th.join().unwrap();
    assert!(
        matches!(err, ApiError::Protocol(ref m) if m.to_ascii_lowercase().contains("redirect")),
        "expected redirect rejection, got {err:?}"
    );

    // 3. Reject extra unknown fields (server contract: strictly {publicKey} only).
    let (extra_url, _h, th) = start_one_shot_http_server(
        "200 OK",
        "",
        json!({"publicKey": valid_key, "extra": true}).to_string(),
    );
    let err = client.discover_service(&extra_url).unwrap_err();
    th.join().unwrap();
    assert!(matches!(err, ApiError::Protocol(_)));

    // 4. Reject weak (all-zero small-order) Ed25519 key.
    let weak_key = STANDARD.encode([0u8; 32]);
    let (weak_url, _h, th) = start_one_shot_http_server(
        "200 OK",
        "",
        json!({"publicKey": weak_key}).to_string(),
    );
    let err = client.discover_service(&weak_url).unwrap_err();
    th.join().unwrap();
    assert!(matches!(err, ApiError::Protocol(ref m) if m.contains("weak")));

    // 5. Reject plain HTTP for non-loopback hosts, embedded credentials, query, and fragments.
    for bad in [
        "http://example.com",
        "https://user:pass@example.com",
        "https://example.com?foo=bar",
        "https://example.com#frag",
        "ftp://example.com",
        "",
    ] {
        assert!(
            client.discover_service(bad).is_err(),
            "expected invalid discovery URL to be rejected: {bad}"
        );
    }
}

#[derive(Default)]
struct FakeHost {
    state: Mutex<HostResponse>,
    next_status: Mutex<Option<HostResponse>>,
    requests: Mutex<Vec<HostRequest>>,
    on_status: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl FakeHost {
    fn set_response(&self, resp: HostResponse) {
        *self.state.lock().unwrap() = resp;
    }

    fn take_requests(&self) -> Vec<HostRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl HostBridge for FakeHost {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.requests.lock().unwrap().push(req.clone());
        if req.action == HostAction::Status {
            let hook = self.on_status.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        if req.action == HostAction::Status
            && let Some(reply) = self.next_status.lock().unwrap().take()
        {
            return reply;
        }
        self.state.lock().unwrap().clone()
    }
}

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct FakeApi {
    signing: SigningKey,
    token: String,
    account: String,
    diagnostics_calls: AtomicUsize,
    login_calls: AtomicUsize,
}

impl ControlApi for FakeApi {
    fn login(
        &self,
        _api_url: &str,
        _email: &str,
        _password: &str,
        _device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        self.login_calls.fetch_add(1, Ordering::SeqCst);
        Ok(LoginApiResponse {
            token: self.token.clone(),
            account: self.account.clone(),
        })
    }

    fn get_config(&self, _api_url: &str, _token: &str) -> Result<ConfigApiResponse, ApiError> {
        Ok(sign_config(
            &self.signing,
            "00000000-0000-4000-8000-000000000001",
            1,
            2_000_000_000,
            "port: 7890\n",
        ))
    }

    fn post_report(
        &self,
        _api_url: &str,
        _token: &str,
        _report: &TrafficReport,
    ) -> Result<(), ApiError> {
        Ok(())
    }

    fn post_diagnostics(
        &self,
        _api_url: &str,
        _token: &str,
        _connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        self.diagnostics_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn logout(&self, _api_url: &str, _token: &str) -> Result<(), ApiError> {
        Ok(())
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

struct StubDiscovery {
    result: Mutex<Result<(String, String), ApiError>>,
}

impl ServiceDiscovery for StubDiscovery {
    fn discover_service(&self, _raw_url: &str) -> Result<dingo_core::types::DiscoveredService, ApiError> {
        match self.result.lock().unwrap().clone() {
            Ok((url, key)) => Ok(dingo_core::types::DiscoveredService { url, key }),
            Err(e) => Err(e),
        }
    }
}

#[test]
fn operator_manager_discovery_is_read_only_preserves_manual_pins_and_handles_scan_and_product_info() {
    let (signing_a, _pk_a, key_a) = test_keypair(11);
    let (_signing_b, _pk_b, key_b) = test_keypair(22);
    let url_a = "https://alpha.example";

    // Pin decision state machine checks.
    let op_a = parse_operator_pair(url_a, &key_a).unwrap();
    assert_eq!(
        evaluate_pin_decision(None, url_a, &key_a).unwrap(),
        PinDecision::RequiresFirstTrust {
            url: url_a.to_owned(),
            public_key: key_a.clone(),
        }
    );
    assert_eq!(
        evaluate_pin_decision(Some((&op_a, PinSource::Manual)), "https://ALPHA.example:443", &key_a)
            .unwrap(),
        PinDecision::AlreadyTrusted
    );
    assert_eq!(
        evaluate_pin_decision(Some((&op_a, PinSource::Manual)), url_a, &key_b).unwrap(),
        PinDecision::KeyMismatch {
            url: url_a.to_owned(),
            pinned_key: key_a.clone(),
            pinned_source: PinSource::Manual,
            discovered_key: key_b.clone(),
        }
    );

    let dir = TempDir::new("op-mgr");
    let override_store = Arc::new(MemoryOperatorOverrideStore::new(Some(
        PersistedOperatorOverride::new_with_source(url_a, &key_a, PinSource::Manual),
    )));
    let host = Arc::new(FakeHost::default());
    let api = Arc::new(FakeApi {
        signing: signing_a,
        token: "tok-1".to_owned(),
        account: "alice@example.com".to_owned(),
        diagnostics_calls: AtomicUsize::new(0),
        login_calls: AtomicUsize::new(0),
    });
    let keychain = SharedMemoryKeychain::default();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));

    let host_c = Arc::clone(&host);
    let api_c = Arc::clone(&api);
    let kc_c = keychain.clone();
    let clock_c = Arc::clone(&clock);
    let data_dir = dir.0.clone();

    let mgr = OperatorManager::new_with_extras(
        Arc::clone(&override_store) as Arc<dyn OperatorOverrideStore>,
        Arc::new(|| OperatorConfigState::Unconfigured("no default".to_owned())),
        Arc::new(move |op| {
            let scope = StorageScope::new("net.xvv.dingo.ios", &op);
            let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
            let secret_store: Arc<dyn SecretStore> =
                Arc::new(SharedKeychainSecretStore::new(scope, kc_c.clone()));
            Arc::new(DingoService::new_with_options(
                op,
                Arc::clone(&api_c) as Arc<dyn ControlApi>,
                Arc::clone(&host_c) as Arc<dyn HostBridge>,
                state_store,
                secret_store,
                Arc::clone(&clock_c) as Arc<dyn Clock>,
                ServicePlatformPolicy::ios_app(),
                Some(SharedCoordinationStore::new(&data_dir)),
            ))
        }),
        Arc::new(StubDiscovery {
            result: Mutex::new(Ok((url_a.to_owned(), key_b.clone()))),
        }),
        Arc::new(|| ProductInfo {
            version: "1.6.1".to_owned(),
            build: "42".to_owned(),
        }),
        Some(SharedCoordinationStore::new(&dir.0)),
    );

    // 1. A legacy scan request fails immediately without a host call.
    let scan_raw = mgr.handle_request_json(r#"{"action":"scanSetupLink"}"#);
    let scan: Value = serde_json::from_str(&scan_raw).unwrap();
    assert_eq!(scan["ok"], false);
    assert!(scan["error"].is_string());
    assert!(host.take_requests().is_empty());

    // 2. discoverServer returns discovered key WITHOUT overwriting manual pin or sending credentials.
    let disc_raw = mgr.handle_request_json(&json!({"action": "discoverServer", "url": url_a}).to_string());
    let disc: Value = serde_json::from_str(&disc_raw).unwrap();
    assert_eq!(disc["ok"], true);
    assert_eq!(disc["url"], url_a);
    assert_eq!(disc["key"], key_b);
    assert_eq!(api.login_calls.load(Ordering::SeqCst), 0);
    let stored = override_store.snapshot().unwrap();
    assert_eq!(stored.public_key, key_a, "discoverServer must NEVER overwrite manual pin");
    assert_eq!(stored.pinned_by, PinSource::Manual);

    // 3. Setting the SAME (url, key) with source="discovered" must NEVER downgrade Manual pin.
    let _ = mgr.handle_request_json(
        &json!({"action": "setServer", "url": url_a, "publicKey": key_a, "source": "discovered"})
            .to_string(),
    );
    assert_eq!(override_store.snapshot().unwrap().pinned_by, PinSource::Manual);

    // 4. productInfo returns {ok:true, version, build}.
    let info_raw = mgr.handle_request_json(r#"{"action":"productInfo"}"#);
    let info: Value = serde_json::from_str(&info_raw).unwrap();
    assert_eq!(info, json!({"ok": true, "version": "1.6.1", "build": "42"}));

    host.take_requests();
    let reply = mgr.handle_request(
        OperatorRequest::Service(ClientRequest::Status),
        RequestContext { request_id: 57, locale: dingo_core::i18n::Locale::En },
    );
    let OperatorResponse::Snapshot { snapshot, .. } = reply else {
        panic!("expected a status snapshot");
    };
    assert_eq!(snapshot.request_id, 57);
    let requests = host.take_requests();
    assert!(requests.iter().any(|req| req.request_id == Some(57)));
    assert!(requests.iter().all(|req| req.session_epoch == Some(snapshot.session_epoch)));

    // 5. Legacy persisted override JSON without `pinnedBy` loads cleanly as PinSource::Manual.
    let file_override = FileOperatorOverrideStore::new(dir.0.clone(), "net.xvv.dingo.ios");
    fs::write(
        file_override.path(),
        json!({"version": 1, "url": url_a, "publicKey": key_a}).to_string(),
    )
    .unwrap();
    let loaded = file_override.load().unwrap().unwrap();
    assert_eq!(loaded.pinned_by, PinSource::Manual);

    // The retiring service logs out under A. Its last write must not become B's epoch.
    let url_b = "https://beta.example";
    let next = parse_operator_pair(url_b, &key_b).unwrap();
    let reply = mgr.handle_request(
        OperatorRequest::SetServer {
            url: url_b.to_owned(),
            public_key: key_b,
            source: PinSource::Manual,
        },
        RequestContext { request_id: 58, locale: dingo_core::i18n::Locale::En },
    );
    let OperatorResponse::Snapshot { snapshot, server } = reply else {
        panic!("expected the new service snapshot");
    };
    assert_eq!(server.server_url, url_b);
    let epoch = SharedCoordinationStore::new(&dir.0).read_session_epoch().unwrap();
    assert_eq!(epoch.scope_fingerprint, next.scope_fingerprint());
    assert_eq!(snapshot.session_epoch, epoch.epoch);
    assert!(!epoch.signed_in);
    assert!(epoch.account.is_none());
}

#[test]
fn ios_app_preserves_local_flows_and_yields_managed_reporting_to_extension() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Verify the app does not send active rows while the extension owns the tunnel.
    let ws_connections_frames = Arc::new(AtomicUsize::new(0));
    let ws_heartbeats = Arc::new(AtomicUsize::new(0));
    let ws_active_count = Arc::new(AtomicUsize::new(0));
    let ws_watch_sent = Arc::new(AtomicBool::new(false));
    let ws_stop = Arc::new(AtomicBool::new(false));

    let (ws_port, server_handle) = {
        let conn_frames = Arc::clone(&ws_connections_frames);
        let hbs = Arc::clone(&ws_heartbeats);
        let active = Arc::clone(&ws_active_count);
        let watch_sent = Arc::clone(&ws_watch_sent);
        let stop_flag = Arc::clone(&ws_stop);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let th = std::thread::spawn(move || {
            let srt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            srt.block_on(async move {
                let listener = AsyncTcpListener::from_std(listener).unwrap();
                while !stop_flag.load(Ordering::Acquire) {
                    let accept =
                        tokio::time::timeout(Duration::from_millis(40), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept else {
                        continue;
                    };
                    let conn_frames = Arc::clone(&conn_frames);
                    let hbs = Arc::clone(&hbs);
                    let active = Arc::clone(&active);
                    let watch_sent = Arc::clone(&watch_sent);
                    tokio::spawn(async move {
                        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                            return;
                        };
                        active.fetch_add(1, Ordering::SeqCst);
                        // Request watch before the extension takes ownership.
                        let _ = ws
                            .send(Message::Text(r#"{"type":"watch","enabled":true}"#.into()))
                            .await;
                        watch_sent.store(true, Ordering::SeqCst);
                        while let Some(Ok(msg)) = ws.next().await {
                            if let Message::Text(txt) = msg
                                && let Ok(v) = serde_json::from_str::<Value>(txt.as_str())
                            {
                                match v.get("type").and_then(Value::as_str) {
                                    Some("heartbeat") => {
                                        hbs.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Some("connections") if v["flows"] != serde_json::json!([]) => {
                                        conn_frames.fetch_add(1, Ordering::SeqCst);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });
        });
        (port, th)
    };
    drop(rt);

    let (signing, pub_bytes, _key_b64) = test_keypair(33);
    let api_url = format!("http://127.0.0.1:{ws_port}");
    let op_cfg = OperatorConfig {
        api_url: api_url.clone(),
        config_key: pub_bytes,
    };
    let scope_fp = op_cfg.scope_fingerprint();
    let op_state = OperatorConfigState::Configured(op_cfg);

    let dir = TempDir::new("ios-app-policy");
    let coord = SharedCoordinationStore::new(&dir.0);
    let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);
    let state_store = Arc::new(FileStateStore::new_scoped(dir.0.clone(), &scope));
    let keychain = SharedMemoryKeychain::default();
    let secret_store: Arc<dyn SecretStore> =
        Arc::new(SharedKeychainSecretStore::new(scope.clone(), keychain.clone()));
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let host = Arc::new(FakeHost::default());
    let api = Arc::new(FakeApi {
        signing: signing.clone(),
        token: "ios-tok-1".to_owned(),
        account: "mobile@example.com".to_owned(),
        diagnostics_calls: AtomicUsize::new(0),
        login_calls: AtomicUsize::new(0),
    });

    // Seed fixed device_id so FakeApi signed config matches.
    let mut initial_state = state_store.load().unwrap();
    initial_state.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
    state_store.save(&initial_state).unwrap();

    let svc = Arc::new(DingoService::new_with_options(
        op_state,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&host) as Arc<dyn HostBridge>,
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&secret_store),
        Arc::clone(&clock) as Arc<dyn Clock>,
        ServicePlatformPolicy::ios_app(),
        Some(coord.clone()),
    ));

    let rt_cfg = RealtimeConfig {
        heartbeat_interval: Duration::from_millis(80),
        watch_interval: Duration::from_millis(50),
        ping_interval: Duration::from_secs(10),
        pong_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(2),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        legacy_backoff: Duration::from_millis(200),
        stable_reset_duration: Duration::from_millis(200),
        tls_config_override: None,
        device_info_override: Some(None),
    };
    svc.start_realtime_with_config(rt_cfg);

    // 1. Login on iOS: diagnostics are armed; secrets MUST be in Keychain only.
    let login_snap = svc.handle_request(ClientRequest::Login {
        email: "mobile@example.com".to_owned(),
        password: "secret".to_owned(),
    });
    assert_eq!(login_snap.account.as_deref(), Some("mobile@example.com"));
    assert!(login_snap.diagnostics);
    assert_eq!(secret_store.get_token().unwrap().as_deref(), Some("ios-tok-1"));
    assert!(secret_store.get_config().unwrap().is_some());
    // Verify ZERO plaintext secret files exist inside the App Group dir.
    let scoped_dir = scope.scoped_dir(&dir.0);
    assert!(!scoped_dir.join("device-token").exists());
    assert!(!scoped_dir.join("verified-config.json").exists());

    // Wait for App WS to connect while disconnected and receive watch=true.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2)
        && (!ws_watch_sent.load(Ordering::SeqCst) || ws_heartbeats.load(Ordering::SeqCst) < 2)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ws_watch_sent.load(Ordering::SeqCst), "App WS should connect while disconnected");
    assert!(ws_heartbeats.load(Ordering::SeqCst) >= 2);

    // The preference is shared with the tunnel extension.
    let diag_snap = svc.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(diag_snap.diagnostics);

    // 3. Foreground status IPC returns REAL local flows + activeTcp + partial, AND suppresses
    //    any stray remote diagnostics connections!
    let now_ms = clock.now_ms();
    host.set_response(HostResponse {
        sampled_at: None,
        state: TunnelState::Connected,
        uploaded: 4096,
        downloaded: 8192,
        connected_at: Some(now_ms - 5_000),
        error: None,
        revision: 1,
        connections: vec![DiagnosticConnection {
            id: Uuid::new_v4().to_string(),
            started_at: now_ms - 2_000,
            ended_at: now_ms - 1_000,
            domain: "example.com".to_owned(),
            uploaded: 100,
            downloaded: 200,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        }],
        active_tcp: 2,
        flows: vec![FlowRow {
            detail: None,
            id: "flow-ios-1".to_owned(),
            started_at: now_ms - 1_000,
            ended_at: 0,
            domain: "api.example.com".to_owned(),
            rule: "DOMAIN-SUFFIX".to_owned(),
            policy: "PROXY".to_owned(),
            outbound: "Tokyo".to_owned(),
            route: Vec::new(),
            uploaded: 512,
            downloaded: 1024,
            count: 1,
            network: Some("tcp".to_owned()),
            status: Some("active".to_owned()),
            latency_ms: Some(38),
        }],
        partial: true,
        request_id: 0,
        session_epoch: 0,
        error_kind: None,
        probe_result: None,
    });
    // An old host may omit both ids. The current caller must still receive its own id.
    let status_snap = served_status(&svc, &host, 103);
    assert_eq!(status_snap.request_id, 103);
    let shared_epoch = coord.read_session_epoch().unwrap().epoch;
    assert_eq!(status_snap.session_epoch, shared_epoch);
    assert_eq!(status_snap.state, TunnelState::Connected);
    assert_eq!(status_snap.active_tcp, 2);
    assert!(status_snap.partial, "local partial flag must flow through to iOS UI");
    assert_eq!(status_snap.flows.len(), 1, "local iOS UI flows MUST be preserved");
    assert_eq!(status_snap.flows[0].domain, "api.example.com");
    assert_eq!(status_snap.flows[0].outbound, "Tokyo");
    assert_eq!(status_snap.flows[0].latency_ms, Some(38));

    // The app must not duplicate extension uploads or active watch rows.
    assert_eq!(api.diagnostics_calls.load(Ordering::SeqCst), 0);
    let requests = host.take_requests();
    assert!(
        requests
            .iter()
            .any(|req| { req.request_id == Some(103) && req.session_epoch == Some(shared_epoch) })
    );
    for req in requests {
        assert!(req.request_id.is_some_and(|id| id > 0));
    }
    assert_eq!(
        ws_connections_frames.load(Ordering::SeqCst),
        0,
        "yielded app must not stream live rows"
    );
    assert!(svc.is_ws_yielded(), "iOS App must yield WS when tunnel is Connected");

    // Wait for App WS connection to drop after yielding.
    let drop_start = Instant::now();
    while drop_start.elapsed() < Duration::from_secs(2)
        && ws_active_count.load(Ordering::SeqCst) > 0
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        ws_active_count.load(Ordering::SeqCst),
        0,
        "App WS must close when yielded to Extension"
    );

    let current_host = host.state.lock().unwrap().clone();
    for (reply_id, reply_epoch) in [(103, shared_epoch), (104, shared_epoch + 1)] {
        host.set_response(HostResponse {
            request_id: reply_id,
            session_epoch: reply_epoch,
            downloaded: 77777,
            revision: 99,
            ..HostResponse::default()
        });
        let stale = served_status(&svc, &host, 104);
        assert_eq!(stale.request_id, 104);
        assert_eq!(
            stale.error_kind,
            Some(dingo_core::types::ControlErrorKind::StaleSession)
        );
        assert_eq!(stale.state, TunnelState::Connected);
        assert_eq!(stale.downloaded, status_snap.downloaded);
        assert_eq!(stale.revision, status_snap.revision);
        assert_eq!(stale.flows, status_snap.flows);
        assert!(svc.is_ws_yielded());
    }
    host.set_response(current_host);
    served_status(&svc, &host, 105);
    let json = svc.handle_request_json(r#"{"action":"status","requestId":105}"#);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["requestId"],
        105
    );
    assert!(
        host.take_requests()
            .iter()
            .any(|req| req.request_id == Some(105))
    );

    // 4. Simulate Extension updating shared 35-day `hours` + refreshed rev 2 config in Keychain.
    let hour_bucket = (now_ms / 3_600_000) * 3_600_000;
    state_store
        .save_hours(
            "mobile@example.com",
            &[Hour {
                at: hour_bucket,
                uploaded: 11_111,
                downloaded: 22_222,
            }],
        )
        .unwrap();
    let rev2 = sign_config(
        &signing,
        "00000000-0000-4000-8000-000000000001",
        2,
        2_100_000_000,
        "port: 7891\n",
    );
    secret_store
        .set_config(&VerifiedConfig {
            revision: rev2.revision,
            expires_at: rev2.expires_at as u64,
            device_id: rev2.device_id,
            yaml: rev2.yaml,
            signature: rev2.signature,
        })
        .unwrap();
    let ext_snap = served_status(&svc, &host, 107);
    assert_eq!(ext_snap.hours.len(), 1);
    assert_eq!(ext_snap.hours[0].uploaded, 11_111);
    assert_eq!(ext_snap.hours[0].downloaded, 22_222);

    // 5. Extension publishes active WS lease; even if tunnel reports Disconnected, App stays yielded
    //    until Extension releases lease or TTL expires.
    coord
        .upsert_extension_ws_lease("ext-sess-1", &scope_fp, now_ms)
        .unwrap();
    host.set_response(HostResponse::default());
    served_status(&svc, &host, 108);
    assert!(svc.is_ws_yielded(), "App must stay yielded while Extension lease is fresh");

    // Advance past lease TTL -> App reclaims WS.
    clock.set(now_ms + WS_LEASE_TTL_MS + 1_000);
    served_status(&svc, &host, 109);
    assert!(!svc.is_ws_yielded(), "App should reclaim WS after stale Extension lease expires");

    // A stale final sample must neither update totals nor swallow an explicit disconnect.
    *host.next_status.lock().unwrap() = Some(HostResponse {
        request_id: 105,
        session_epoch: shared_epoch,
        state: TunnelState::Connected,
        downloaded: 999_999,
        ..HostResponse::default()
    });
    host.take_requests();
    let stopped = svc.handle_request_with_context(ClientRequest::Disconnect, 106);
    assert_eq!(stopped.state, TunnelState::Disconnected);
    assert_eq!(stopped.error_kind, None);
    assert_eq!(stopped.hours, ext_snap.hours);
    assert!(host.take_requests().iter().any(|req| {
        req.action == HostAction::Disconnect
            && req.request_id == Some(106)
            && req.session_epoch == Some(shared_epoch)
    }));

    // 6. Simulate Extension background revocation via shared SessionEpoch -> App signs out cleanly!
    coord
        .publish_session_epoch(&scope_fp, None, false, true, clock.now_ms())
        .unwrap();
    let revoked_snap = svc.handle_request(ClientRequest::Status);
    assert_eq!(revoked_snap.account, None);
    assert!(
        revoked_snap
            .error
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("revoked")),
        "expected revocation error after extension epoch, got {:?}",
        revoked_snap.error
    );

    drop(svc);
    ws_stop.store(true, Ordering::Release);
    let _ = server_handle.join();
}

/// `Status` answers from cache while the realtime worker holds the operation lock. Retry until
/// this call actually reached the host, so assertions about its reply are not scheduling luck.
fn served_status(svc: &DingoService, host: &FakeHost, request_id: u64) -> Snapshot {
    let served = || {
        host.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|req| req.request_id == Some(request_id))
            .count()
    };
    let before = served();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = svc.handle_request_with_context(ClientRequest::Status, request_id);
        if served() > before {
            return snapshot;
        }
        assert!(Instant::now() < deadline, "status never reached the host");
        std::thread::yield_now();
    }
}

#[test]
fn busy_status_hides_a_session_signed_out_by_another_process() {
    for revoked in [true, false] {
        let (signing, _public, key) = test_keypair(64);
        let op = parse_operator_pair("https://busy-status.example", &key).unwrap();
        let dir = TempDir::new("busy-status");
        let coord = SharedCoordinationStore::new(&dir.0);
        let scope = StorageScope::new(
            "net.xvv.dingo.ios",
            &OperatorConfigState::Configured(op.clone()),
        );
        let state_store = FileStateStore::new_scoped(dir.0.clone(), &scope);
        let mut persisted = state_store.load().unwrap();
        persisted.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
        state_store.save(&persisted).unwrap();
        let host = Arc::new(FakeHost::default());
        let svc = DingoService::new_with_options(
            OperatorConfigState::Configured(op.clone()),
            Arc::new(FakeApi {
                signing,
                token: "tok-busy".to_owned(),
                account: "busy@example.com".to_owned(),
                diagnostics_calls: AtomicUsize::new(0),
                login_calls: AtomicUsize::new(0),
            }),
            Arc::clone(&host) as Arc<dyn HostBridge>,
            Arc::new(state_store),
            Arc::new(SharedKeychainSecretStore::new(
                scope,
                SharedMemoryKeychain::default(),
            )),
            Arc::new(FakeClock::new(1_700_000_000_000)),
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );
        let login = svc.handle_request(ClientRequest::Login {
            email: "busy@example.com".to_owned(),
            password: "pw".to_owned(),
        });
        assert_eq!(login.account.as_deref(), Some("busy@example.com"));
        host.set_response(HostResponse {
            state: TunnelState::Connected,
            downloaded: 42,
            connected_at: Some(1_699_999_999_000),
            ..HostResponse::default()
        });
        let connected = svc.handle_request(ClientRequest::Status);
        assert_eq!(connected.state, TunnelState::Connected);

        // Park one operation inside the host call so that it keeps the operation lock.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        *host.on_status.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        }));

        std::thread::scope(|threads| {
            let in_flight = threads.spawn(|| svc.handle_request(ClientRequest::Status));
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            let published = coord
                .publish_session_epoch(&op.scope_fingerprint(), None, false, revoked, 1)
                .unwrap();

            let busy = svc.handle_request_with_context(ClientRequest::Status, 7);
            release_tx.send(()).unwrap();
            let in_flight = in_flight.join().unwrap();
            host.set_response(HostResponse::default());
            let after = svc.handle_request(ClientRequest::Status);

            assert_eq!(busy.request_id, 7);
            for snapshot in [&busy, &in_flight, &after] {
                assert_eq!(snapshot.account, None);
                assert_eq!(snapshot.session_epoch, published.epoch);
                assert_eq!(snapshot.downloaded, 0);
                assert!(snapshot.hours.is_empty());
                assert!(snapshot.flows.is_empty());
            }
            assert_eq!(busy.state, TunnelState::Disconnected);
            assert_eq!(
                busy.error_kind == Some(dingo_core::types::ControlErrorKind::Revoked),
                revoked
            );
            assert_eq!(busy.error.is_some(), revoked);
        });
    }
}

#[derive(Clone)]
struct FlakyKeychain {
    inner: SharedMemoryKeychain,
    fail_next_set: Arc<AtomicBool>,
}

impl KeychainBackend for FlakyKeychain {
    fn get_item(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner.get_item(service, account)
    }

    fn set_item(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        if self.fail_next_set.swap(false, Ordering::SeqCst) {
            return Err("transient keychain lock error".to_owned());
        }
        self.inner.set_item(service, account, value)
    }

    fn delete_item(&self, service: &str, account: &str) -> Result<(), String> {
        self.inner.delete_item(service, account)
    }
}

struct HookedLogoutApi {
    signing: SigningKey,
    token: String,
    account: String,
    logout_calls: AtomicUsize,
    on_logout: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ControlApi for HookedLogoutApi {
    fn login(
        &self,
        _api_url: &str,
        _email: &str,
        _password: &str,
        _device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        Ok(LoginApiResponse {
            token: self.token.clone(),
            account: self.account.clone(),
        })
    }

    fn get_config(&self, _api_url: &str, _token: &str) -> Result<ConfigApiResponse, ApiError> {
        Ok(sign_config(
            &self.signing,
            "00000000-0000-4000-8000-000000000001",
            1,
            2_000_000_000,
            "port: 7890\n",
        ))
    }

    fn post_report(
        &self,
        _api_url: &str,
        _token: &str,
        _report: &TrafficReport,
    ) -> Result<(), ApiError> {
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

    fn logout(&self, _api_url: &str, _token: &str) -> Result<(), ApiError> {
        self.logout_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.on_logout.lock().unwrap().take() {
            hook();
        }
        Ok(())
    }
}

#[test]
fn server_switch_a_to_b_retires_a_without_overwriting_b_shared_epoch() {
    let (signing_a, _pk_a, key_a) = test_keypair(61);
    let (_signing_b, _pk_b, key_b) = test_keypair(62);
    let (_signing_c, _pk_c, key_c) = test_keypair(63);
    let url_a = "https://alpha-switch.example";
    let url_b = "https://beta-switch.example";
    let url_c = "https://gamma-switch.example";
    let op_a = parse_operator_pair(url_a, &key_a).unwrap();
    let op_b = parse_operator_pair(url_b, &key_b).unwrap();
    let op_c = parse_operator_pair(url_c, &key_c).unwrap();

    let dir = TempDir::new("switch-a-to-b");
    let coord = SharedCoordinationStore::new(&dir.0);
    let keychain = SharedMemoryKeychain::default();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let host = Arc::new(FakeHost::default());

    // Pre-seed A with fixed device_id and B with an already-saved signed-in session.
    let scope_a = StorageScope::new(
        "net.xvv.dingo.ios",
        &OperatorConfigState::Configured(op_a.clone()),
    );
    let state_a = FileStateStore::new_scoped(dir.0.clone(), &scope_a);
    let mut persisted_a = state_a.load().unwrap();
    persisted_a.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
    state_a.save(&persisted_a).unwrap();
    let secrets_a = SharedKeychainSecretStore::new(scope_a, keychain.clone());

    let scope_b = StorageScope::new(
        "net.xvv.dingo.ios",
        &OperatorConfigState::Configured(op_b.clone()),
    );
    let state_b = FileStateStore::new_scoped(dir.0.clone(), &scope_b);
    let mut persisted_b = state_b.load().unwrap();
    persisted_b.account = Some("bob@beta.example".to_owned());
    state_b.save(&persisted_b).unwrap();
    let secrets_b = SharedKeychainSecretStore::new(scope_b, keychain.clone());
    secrets_b.set_token("tok-b-existing").unwrap();

    let api = Arc::new(HookedLogoutApi {
        signing: signing_a,
        token: "tok-a".to_owned(),
        account: "alice@alpha.example".to_owned(),
        logout_calls: AtomicUsize::new(0),
        on_logout: Mutex::new(None),
    });

    let override_store = Arc::new(FileOperatorOverrideStore::new(
        dir.0.clone(),
        "net.xvv.dingo.ios",
    ));
    override_store
        .save(&PersistedOperatorOverride::new_with_source(
            url_a,
            &key_a,
            PinSource::Manual,
        ))
        .unwrap();

    let api_c = Arc::clone(&api);
    let host_c = Arc::clone(&host);
    let kc_c = keychain.clone();
    let clock_c = Arc::clone(&clock);
    let data_dir = dir.0.clone();

    let mgr = OperatorManager::new_with_extras(
        Arc::clone(&override_store) as Arc<dyn OperatorOverrideStore>,
        Arc::new(|| OperatorConfigState::Unconfigured("no default".to_owned())),
        Arc::new(move |op| {
            let scope = StorageScope::new("net.xvv.dingo.ios", &op);
            let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
            let secret_store: Arc<dyn SecretStore> =
                Arc::new(SharedKeychainSecretStore::new(scope, kc_c.clone()));
            Arc::new(DingoService::new_with_options(
                op,
                Arc::clone(&api_c) as Arc<dyn ControlApi>,
                Arc::clone(&host_c) as Arc<dyn HostBridge>,
                state_store,
                secret_store,
                Arc::clone(&clock_c) as Arc<dyn Clock>,
                ServicePlatformPolicy::ios_app(),
                Some(SharedCoordinationStore::new(&data_dir)),
            ))
        }),
        Arc::new(StubDiscovery {
            result: Mutex::new(Err(ApiError::Network("unused".to_owned()))),
        }),
        Arc::new(|| ProductInfo {
            version: "1.6.1".to_owned(),
            build: "42".to_owned(),
        }),
        Some(coord.clone()),
    );

    // Sign into A so A has active credentials and shared epoch under scope A.
    let login_reply = mgr.handle_request(
        OperatorRequest::Service(ClientRequest::Login {
            email: "alice@alpha.example".to_owned(),
            password: "pw".to_owned(),
        }),
        RequestContext {
            request_id: 1,
            locale: dingo_core::i18n::Locale::En,
        },
    );
    let OperatorResponse::Snapshot { snapshot: snap_a, .. } = login_reply else {
        panic!("expected login snapshot");
    };
    assert_eq!(snap_a.account.as_deref(), Some("alice@alpha.example"));
    assert_eq!(secrets_a.get_token().unwrap().as_deref(), Some("tok-a"));
    let epoch_a = coord.read_session_epoch().unwrap();
    assert_eq!(epoch_a.scope_fingerprint, op_a.scope_fingerprint());
    assert!(epoch_a.signed_in);

    // Switch A -> B: A logs out and cleans A's secrets, while B's saved session becomes the final epoch.
    let switch_ab = mgr.handle_request(
        OperatorRequest::SetServer {
            url: url_b.to_owned(),
            public_key: key_b,
            source: PinSource::Manual,
        },
        RequestContext {
            request_id: 2,
            locale: dingo_core::i18n::Locale::En,
        },
    );
    let OperatorResponse::Snapshot {
        snapshot: snap_b,
        server: meta_b,
    } = switch_ab
    else {
        panic!("expected B snapshot");
    };
    assert_eq!(meta_b.server_url, url_b);
    assert_eq!(api.logout_calls.load(Ordering::SeqCst), 1);
    assert_eq!(secrets_a.get_token().unwrap(), None);
    assert_eq!(secrets_a.get_config().unwrap(), None);
    assert_eq!(
        secrets_b.get_token().unwrap().as_deref(),
        Some("tok-b-existing")
    );
    let epoch_b = coord.read_session_epoch().unwrap();
    assert_eq!(epoch_b.scope_fingerprint, op_b.scope_fingerprint());
    assert!(epoch_b.signed_in);
    assert!(!epoch_b.revoked);
    assert_eq!(epoch_b.account.as_deref(), Some("bob@beta.example"));
    assert_eq!(snap_b.session_epoch, epoch_b.epoch);
    assert_eq!(snap_b.account.as_deref(), Some("bob@beta.example"));

    // Switch B -> C (where C has no credentials): B cleans up and C's signed-out epoch wins.
    let switch_bc = mgr.handle_request(
        OperatorRequest::SetServer {
            url: url_c.to_owned(),
            public_key: key_c,
            source: PinSource::Manual,
        },
        RequestContext {
            request_id: 3,
            locale: dingo_core::i18n::Locale::En,
        },
    );
    let OperatorResponse::Snapshot { snapshot: snap_c, .. } = switch_bc else {
        panic!("expected C snapshot");
    };
    assert_eq!(secrets_b.get_token().unwrap(), None);
    let epoch_c = coord.read_session_epoch().unwrap();
    assert_eq!(epoch_c.scope_fingerprint, op_c.scope_fingerprint());
    assert!(!epoch_c.signed_in);
    assert!(epoch_c.account.is_none());
    assert_eq!(snap_c.session_epoch, epoch_c.epoch);

    // Direct regression: if an old A service's Logout network call finishes AFTER B already
    // published a newer shared epoch, A's final cleanup must clean A's scope WITHOUT overwriting B.
    let dir2 = TempDir::new("late-a-logout");
    let coord2 = SharedCoordinationStore::new(&dir2.0);
    let kc2 = SharedMemoryKeychain::default();
    let scope_a2 = StorageScope::new(
        "net.xvv.dingo.ios",
        &OperatorConfigState::Configured(op_a.clone()),
    );
    let state_a2 = Arc::new(FileStateStore::new_scoped(dir2.0.clone(), &scope_a2));
    let mut pa2 = state_a2.load().unwrap();
    pa2.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
    state_a2.save(&pa2).unwrap();
    let secrets_a2: Arc<dyn SecretStore> =
        Arc::new(SharedKeychainSecretStore::new(scope_a2, kc2));
    let coord_hook = coord2.clone();
    let fp_b = op_b.scope_fingerprint();
    let api2 = Arc::new(HookedLogoutApi {
        signing: test_keypair(61).0,
        token: "tok-a2".to_owned(),
        account: "alice@alpha.example".to_owned(),
        logout_calls: AtomicUsize::new(0),
        on_logout: Mutex::new(Some(Box::new(move || {
            coord_hook
                .publish_session_epoch(&fp_b, Some("bob@beta.example"), true, false, 1_700_000_005_000)
                .unwrap();
        }))),
    });
    let svc_a2 = DingoService::new_with_options(
        OperatorConfigState::Configured(op_a),
        Arc::clone(&api2) as Arc<dyn ControlApi>,
        Arc::new(FakeHost::default()),
        Arc::clone(&state_a2) as Arc<dyn StateStore>,
        Arc::clone(&secrets_a2),
        Arc::new(FakeClock::new(1_700_000_000_000)),
        ServicePlatformPolicy::ios_app(),
        Some(coord2.clone()),
    );
    let _ = svc_a2.handle_request(ClientRequest::Login {
        email: "alice@alpha.example".to_owned(),
        password: "pw".to_owned(),
    });
    let late_logout = svc_a2.handle_request(ClientRequest::Logout);
    assert_eq!(late_logout.error_kind, Some(ControlErrorKind::StaleSession));
    assert_eq!(secrets_a2.get_token().unwrap(), None);
    let final_ep = coord2.read_session_epoch().unwrap();
    assert_eq!(final_ep.scope_fingerprint, op_b.scope_fingerprint());
    assert!(final_ep.signed_in);
    assert_eq!(final_ep.account.as_deref(), Some("bob@beta.example"));
}

#[test]
fn login_keychain_failure_releases_epoch_lock_and_recovers_on_retry() {
    let (signing, pub_bytes, _key_b64) = test_keypair(64);
    let op_cfg = OperatorConfig {
        api_url: "https://recover.example".to_owned(),
        config_key: pub_bytes,
    };
    let op_state = OperatorConfigState::Configured(op_cfg.clone());
    let dir = TempDir::new("login-recover");
    let coord = SharedCoordinationStore::new(&dir.0);
    let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);
    let state_store = Arc::new(FileStateStore::new_scoped(dir.0.clone(), &scope));
    let mut persisted = state_store.load().unwrap();
    persisted.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
    state_store.save(&persisted).unwrap();

    let fail_flag = Arc::new(AtomicBool::new(true));
    let keychain = FlakyKeychain {
        inner: SharedMemoryKeychain::default(),
        fail_next_set: Arc::clone(&fail_flag),
    };
    let secret_store: Arc<dyn SecretStore> =
        Arc::new(SharedKeychainSecretStore::new(scope, keychain));
    let api = Arc::new(FakeApi {
        signing,
        token: "tok-recover".to_owned(),
        account: "recover@example.com".to_owned(),
        diagnostics_calls: AtomicUsize::new(0),
        login_calls: AtomicUsize::new(0),
    });
    let svc = DingoService::new_with_options(
        op_state,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::new(FakeHost::default()),
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&secret_store),
        Arc::new(FakeClock::new(1_700_000_000_000)),
        ServicePlatformPolicy::ios_app(),
        Some(coord.clone()),
    );

    // First login fails while saving token to Keychain -> epoch is untouched and lock is released.
    let failed = svc.handle_request(ClientRequest::Login {
        email: "recover@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(failed.account.is_none());
    assert!(
        failed
            .error
            .as_deref()
            .is_some_and(|e| e.contains("transient keychain lock error"))
    );
    assert_eq!(coord.read_session_epoch(), None);

    // Retry immediately succeeds: proves the shared lock was released and state is recoverable.
    let recovered = svc.handle_request(ClientRequest::Login {
        email: "recover@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert_eq!(recovered.account.as_deref(), Some("recover@example.com"));
    assert!(recovered.error.is_none());
    assert_eq!(
        secret_store.get_token().unwrap().as_deref(),
        Some("tok-recover")
    );
    let ep = coord.read_session_epoch().unwrap();
    assert_eq!(ep.epoch, 1);
    assert_eq!(ep.scope_fingerprint, op_cfg.scope_fingerprint());
    assert!(ep.signed_in);
    assert_eq!(ep.account.as_deref(), Some("recover@example.com"));
    assert_eq!(recovered.session_epoch, 1);
}

#[test]
fn stale_service_logout_does_not_overwrite_other_scope_or_newer_same_scope_login() {
    let (signing_a, _pk_a, key_a) = test_keypair(65);
    let (_signing_b, _pk_b, key_b) = test_keypair(66);
    let op_a = parse_operator_pair("https://stale-a.example", &key_a).unwrap();
    let op_b = parse_operator_pair("https://stale-b.example", &key_b).unwrap();

    // 1. Old scope-A service called AFTER scope B already owns the shared epoch:
    //    must leave B's epoch untouched and send no tunnel IPC (no Disconnect/Status).
    {
        let dir = TempDir::new("stale-logout-scope-b");
        let coord = SharedCoordinationStore::new(&dir.0);
        let scope_a = StorageScope::new(
            "net.xvv.dingo.ios",
            &OperatorConfigState::Configured(op_a.clone()),
        );
        let state_a = Arc::new(FileStateStore::new_scoped(dir.0.clone(), &scope_a));
        let mut persisted = state_a.load().unwrap();
        persisted.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
        state_a.save(&persisted).unwrap();
        let secrets_a: Arc<dyn SecretStore> = Arc::new(SharedKeychainSecretStore::new(
            scope_a,
            SharedMemoryKeychain::default(),
        ));
        let host = Arc::new(FakeHost::default());
        let api = Arc::new(HookedLogoutApi {
            signing: signing_a.clone(),
            token: "tok-a-old".to_owned(),
            account: "alice@alpha.example".to_owned(),
            logout_calls: AtomicUsize::new(0),
            on_logout: Mutex::new(None),
        });
        let svc_a = DingoService::new_with_options(
            OperatorConfigState::Configured(op_a.clone()),
            Arc::clone(&api) as Arc<dyn ControlApi>,
            Arc::clone(&host) as Arc<dyn HostBridge>,
            Arc::clone(&state_a) as Arc<dyn StateStore>,
            Arc::clone(&secrets_a),
            Arc::new(FakeClock::new(1_700_000_000_000)),
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );

        let login = svc_a.handle_request(ClientRequest::Login {
            email: "alice@alpha.example".to_owned(),
            password: "pw".to_owned(),
        });
        assert_eq!(login.session_epoch, 1);

        let ep_b = coord
            .publish_session_epoch(
                &op_b.scope_fingerprint(),
                Some("bob@beta.example"),
                true,
                false,
                1_700_000_005_000,
            )
            .unwrap();
        host.take_requests();

        let stale = svc_a.handle_request(ClientRequest::Diagnostics { enabled: false });
        assert_eq!(stale.error_kind, Some(ControlErrorKind::StaleSession));
        assert!(state_a.load().unwrap().diagnostics_auto);
        assert!(host.take_requests().is_empty());

        for _ in 0..2 {
            let stale = svc_a.handle_request(ClientRequest::Logout);
            assert_eq!(stale.error_kind, Some(ControlErrorKind::StaleSession));
            assert_eq!(coord.read_session_epoch(), Some(ep_b.clone()));
            let reqs = host.take_requests();
            assert!(
                !reqs
                    .iter()
                    .any(|r| matches!(r.action, HostAction::Disconnect | HostAction::Status)),
                "stale scope-A logout must not touch scope-B tunnel: {reqs:?}"
            );
            assert_eq!(api.logout_calls.load(Ordering::SeqCst), 0);
        }
    }

    // 2. Old scope-A service called AFTER a newer login in the SAME scope (both pre-existing
    //    and in-flight during POST /v1/logout): must never wipe the newer login's secrets, state,
    //    epoch, or tunnel.
    for in_flight_login in [false, true] {
        let dir = TempDir::new("stale-logout-same-scope");
        let coord = SharedCoordinationStore::new(&dir.0);
        let scope_a = StorageScope::new(
            "net.xvv.dingo.ios",
            &OperatorConfigState::Configured(op_a.clone()),
        );
        let state_a = Arc::new(FileStateStore::new_scoped(dir.0.clone(), &scope_a));
        let mut persisted = state_a.load().unwrap();
        persisted.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
        state_a.save(&persisted).unwrap();
        let secrets_a: Arc<dyn SecretStore> = Arc::new(SharedKeychainSecretStore::new(
            scope_a,
            SharedMemoryKeychain::default(),
        ));
        let host = Arc::new(FakeHost::default());
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));

        let api_new = Arc::new(FakeApi {
            signing: signing_a.clone(),
            token: "tok-a-new".to_owned(),
            account: "bob@alpha.example".to_owned(),
            diagnostics_calls: AtomicUsize::new(0),
            login_calls: AtomicUsize::new(0),
        });
        let svc_new = Arc::new(DingoService::new_with_options(
            OperatorConfigState::Configured(op_a.clone()),
            Arc::clone(&api_new) as Arc<dyn ControlApi>,
            Arc::clone(&host) as Arc<dyn HostBridge>,
            Arc::clone(&state_a) as Arc<dyn StateStore>,
            Arc::clone(&secrets_a),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        ));

        let on_logout: Option<Box<dyn FnOnce() + Send>> = if in_flight_login {
            let svc_new_hook = Arc::clone(&svc_new);
            Some(Box::new(move || {
                let snap = svc_new_hook.handle_request(ClientRequest::Login {
                    email: "bob@alpha.example".to_owned(),
                    password: "pw".to_owned(),
                });
                assert_eq!(snap.account.as_deref(), Some("bob@alpha.example"));
            }))
        } else {
            None
        };
        let api_old = Arc::new(HookedLogoutApi {
            signing: signing_a.clone(),
            token: "tok-a-old".to_owned(),
            account: "alice@alpha.example".to_owned(),
            logout_calls: AtomicUsize::new(0),
            on_logout: Mutex::new(on_logout),
        });
        let svc_old = DingoService::new_with_options(
            OperatorConfigState::Configured(op_a.clone()),
            Arc::clone(&api_old) as Arc<dyn ControlApi>,
            Arc::clone(&host) as Arc<dyn HostBridge>,
            Arc::clone(&state_a) as Arc<dyn StateStore>,
            Arc::clone(&secrets_a),
            Arc::clone(&clock) as Arc<dyn Clock>,
            ServicePlatformPolicy::ios_app(),
            Some(coord.clone()),
        );

        let old_login = svc_old.handle_request(ClientRequest::Login {
            email: "alice@alpha.example".to_owned(),
            password: "pw".to_owned(),
        });
        assert_eq!(old_login.session_epoch, 1);

        if !in_flight_login {
            let new_login = svc_new.handle_request(ClientRequest::Login {
                email: "bob@alpha.example".to_owned(),
                password: "pw".to_owned(),
            });
            assert_eq!(new_login.session_epoch, 2);
            host.take_requests();
        }

        let snap = svc_old.handle_request(ClientRequest::Logout);
        assert_eq!(snap.error_kind, Some(ControlErrorKind::StaleSession));
        if !in_flight_login {
            assert!(
                !host
                    .take_requests()
                    .iter()
                    .any(|r| r.action == HostAction::Disconnect),
                "stale same-scope logout must not disconnect newer login's tunnel"
            );
            assert_eq!(api_old.logout_calls.load(Ordering::SeqCst), 0);
            // A second stale call must still remain rejected without adopting the newer epoch.
            let second = svc_old.handle_request(ClientRequest::Logout);
            assert_eq!(second.error_kind, Some(ControlErrorKind::StaleSession));
            assert!(
                !host
                    .take_requests()
                    .iter()
                    .any(|r| r.action == HostAction::Disconnect)
            );
        }

        assert_eq!(secrets_a.get_token().unwrap().as_deref(), Some("tok-a-new"));
        assert!(secrets_a.get_config().unwrap().is_some());
        assert_eq!(
            state_a.load().unwrap().account.as_deref(),
            Some("bob@alpha.example")
        );
        let ep = coord.read_session_epoch().unwrap();
        assert_eq!(ep.scope_fingerprint, op_a.scope_fingerprint());
        assert!(ep.signed_in);
        assert_eq!(ep.account.as_deref(), Some("bob@alpha.example"));
    }
}

#[test]
fn logout_coordination_lock_or_publish_failure_preserves_shared_persistence_and_recovers_on_retry() {
    let (signing, pub_bytes, _key_b64) = test_keypair(67);
    let op_cfg = OperatorConfig {
        api_url: "https://logout-lock.example".to_owned(),
        config_key: pub_bytes,
    };
    let op_state = OperatorConfigState::Configured(op_cfg.clone());
    let dir = TempDir::new("logout-lock-fail");
    let coord = SharedCoordinationStore::new(&dir.0);
    let scope = StorageScope::new("net.xvv.dingo.ios", &op_state);
    let state_store = Arc::new(FileStateStore::new_scoped(dir.0.clone(), &scope));
    let mut persisted = state_store.load().unwrap();
    persisted.device_id = "00000000-0000-4000-8000-000000000001".to_owned();
    state_store.save(&persisted).unwrap();
    let secret_store: Arc<dyn SecretStore> = Arc::new(SharedKeychainSecretStore::new(
        scope,
        SharedMemoryKeychain::default(),
    ));
    let host = Arc::new(FakeHost::default());
    let api = Arc::new(HookedLogoutApi {
        signing,
        token: "tok-lock".to_owned(),
        account: "lock@example.com".to_owned(),
        logout_calls: AtomicUsize::new(0),
        on_logout: Mutex::new(None),
    });
    let svc = DingoService::new_with_options(
        op_state,
        Arc::clone(&api) as Arc<dyn ControlApi>,
        Arc::clone(&host) as Arc<dyn HostBridge>,
        Arc::clone(&state_store) as Arc<dyn StateStore>,
        Arc::clone(&secret_store),
        Arc::new(FakeClock::new(1_700_000_000_000)),
        ServicePlatformPolicy::ios_app(),
        Some(coord.clone()),
    );

    let login = svc.handle_request(ClientRequest::Login {
        email: "lock@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert_eq!(login.account.as_deref(), Some("lock@example.com"));
    let epoch_before = coord.read_session_epoch().unwrap();
    assert_eq!(epoch_before.epoch, 1);
    let lock_path = coord.session_epoch_path().with_extension("lock");

    // 1. Phase-1 lock failure: must not disconnect, revoke, delete credentials, or save state.
    fs::remove_file(&lock_path).unwrap();
    fs::create_dir(&lock_path).unwrap();
    host.take_requests();
    let phase1_lock_err = svc.handle_request(ClientRequest::Logout);
    assert!(phase1_lock_err.error.is_some());
    assert_eq!(phase1_lock_err.account.as_deref(), Some("lock@example.com"));
    assert_eq!(secret_store.get_token().unwrap().as_deref(), Some("tok-lock"));
    assert!(secret_store.get_config().unwrap().is_some());
    assert_eq!(
        state_store.load().unwrap().account.as_deref(),
        Some("lock@example.com")
    );
    assert_eq!(coord.read_session_epoch(), Some(epoch_before.clone()));
    assert!(
        !host
            .take_requests()
            .iter()
            .any(|r| r.action == HostAction::Disconnect)
    );
    assert_eq!(api.logout_calls.load(Ordering::SeqCst), 0);
    fs::remove_dir(&lock_path).unwrap();

    // 2. Phase-1 publish failure: must not delete credentials or overwrite state without valid guard.
    let epoch_path = coord.session_epoch_path().to_path_buf();
    let saved_epoch_bytes = fs::read(&epoch_path).unwrap();
    fs::remove_file(&epoch_path).unwrap();
    fs::create_dir(&epoch_path).unwrap();
    host.take_requests();
    let phase1_pub_err = svc.handle_request(ClientRequest::Logout);
    assert!(phase1_pub_err.error.is_some());
    assert_eq!(phase1_pub_err.account.as_deref(), Some("lock@example.com"));
    assert_eq!(secret_store.get_token().unwrap().as_deref(), Some("tok-lock"));
    assert!(secret_store.get_config().unwrap().is_some());
    assert_eq!(
        state_store.load().unwrap().account.as_deref(),
        Some("lock@example.com")
    );
    assert!(
        !host
            .take_requests()
            .iter()
            .any(|r| r.action == HostAction::Disconnect)
    );
    assert_eq!(api.logout_calls.load(Ordering::SeqCst), 0);
    fs::remove_dir(&epoch_path).unwrap();
    fs::write(&epoch_path, saved_epoch_bytes).unwrap();

    // 3. Phase-2 lock failure (lock breaks while POST /v1/logout is in flight):
    //    must not delete shared credentials or write state unlocked, must converge auth_transition,
    //    and must succeed cleanly once the lock recovers on retry.
    let lock_path_hook = lock_path.clone();
    *api.on_logout.lock().unwrap() = Some(Box::new(move || {
        fs::remove_file(&lock_path_hook).unwrap();
        fs::create_dir(&lock_path_hook).unwrap();
    }));
    host.take_requests();
    let phase2_lock_err = svc.handle_request(ClientRequest::Logout);
    assert!(phase2_lock_err.error.is_some());
    assert_eq!(phase2_lock_err.account.as_deref(), Some("lock@example.com"));
    assert!(
        host.take_requests()
            .iter()
            .any(|r| r.action == HostAction::Disconnect),
        "phase-1 owned the epoch so tunnel disconnect should run before phase-2 lock failure"
    );
    assert_eq!(secret_store.get_token().unwrap().as_deref(), Some("tok-lock"));
    assert!(secret_store.get_config().unwrap().is_some());
    assert_eq!(
        state_store.load().unwrap().account.as_deref(),
        Some("lock@example.com")
    );

    // 4. Phase-2 publish failure (epoch file becomes unwritable while POST /v1/logout is in flight):
    //    must not delete shared credentials or write state without a valid published guard.
    fs::remove_dir(&lock_path).unwrap();
    let epoch_path_hook = epoch_path.clone();
    *api.on_logout.lock().unwrap() = Some(Box::new(move || {
        fs::remove_file(&epoch_path_hook).unwrap();
        fs::create_dir(&epoch_path_hook).unwrap();
    }));
    let phase2_pub_err = svc.handle_request(ClientRequest::Logout);
    assert!(phase2_pub_err.error.is_some());
    assert_eq!(phase2_pub_err.account.as_deref(), Some("lock@example.com"));
    assert_eq!(secret_store.get_token().unwrap().as_deref(), Some("tok-lock"));
    assert!(secret_store.get_config().unwrap().is_some());
    assert_eq!(
        state_store.load().unwrap().account.as_deref(),
        Some("lock@example.com")
    );

    // Repair epoch path -> retry logout succeeds and leaves service usable for subsequent login.
    fs::remove_dir(&epoch_path).unwrap();
    let retry_logout = svc.handle_request(ClientRequest::Logout);
    assert!(retry_logout.error.is_none());
    assert_eq!(retry_logout.account, None);
    assert_eq!(secret_store.get_token().unwrap(), None);
    assert_eq!(secret_store.get_config().unwrap(), None);
    assert_eq!(state_store.load().unwrap().account, None);
    let final_ep = coord.read_session_epoch().unwrap();
    assert_eq!(final_ep.scope_fingerprint, op_cfg.scope_fingerprint());
    assert!(!final_ep.signed_in);
    assert_eq!(final_ep.epoch, retry_logout.session_epoch);

    let relogin = svc.handle_request(ClientRequest::Login {
        email: "lock@example.com".to_owned(),
        password: "pw".to_owned(),
    });
    assert!(relogin.error.is_none());
    assert_eq!(relogin.account.as_deref(), Some("lock@example.com"));
    assert!(relogin.session_epoch > final_ep.epoch);
}
