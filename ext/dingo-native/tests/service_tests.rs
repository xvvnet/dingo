use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dingo_native::api::{ApiError, ControlApi, UreqApiClient};
use dingo_native::config::{
    OperatorConfig, OperatorConfigState, build_signing_message, parse_operator_config, sha256,
    validate_api_url, validate_config_response, verify_config_signature,
};
use dingo_native::host::HostBridge;
use dingo_native::service::{
    Clock, DingoService, EXPIRY_REFRESH_LEAD_SECS, MAX_DIAGNOSTIC_BATCH,
    MAX_DIAGNOSTIC_PAYLOAD_BYTES, REPORT_INTERVAL_MS, SYNC_INTERVAL_MS,
};
use dingo_native::storage::{
    FileSecretStore, FileStateStore, MemorySecretStore, MemoryStateStore, PersistedState,
    SecretStore, StateStore, StorageScope,
};
use dingo_native::telemetry::{HOUR_MS, HOURS_RETENTION_DAYS, MAX_SNAPSHOT_FLOWS, hour_start};
use dingo_native::types::{
    ClientRequest, ConfigApiResponse, DeviceInfo, DiagnosticConnection, DiagnosticsApiRequest,
    FlowRow, HostAction, HostRequest, HostResponse, Hour, LoginApiResponse, Snapshot,
    TrafficReport, TunnelState, VerifiedConfig,
};
use ed25519_dalek::{Signer, SigningKey};

/// Deterministic test clock.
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

/// Deterministic signing helper using an ephemeral in-memory test key.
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

    fn public_key_b64(&self) -> String {
        STANDARD.encode(self.public_key_bytes())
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

/// Scripted in-memory mock host bridge (never touches macOS VPN or NetworkExtension).
struct FakeHostBridge {
    calls: Mutex<Vec<HostRequest>>,
    state: Mutex<HostResponse>,
    fail_next_reload: Mutex<Option<String>>,
}

impl FakeHostBridge {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            state: Mutex::new(HostResponse::default()),
            fail_next_reload: Mutex::new(None),
        }
    }

    fn set_fail_next_reload(&self, reason: &str) {
        *self.fail_next_reload.lock().unwrap() = Some(reason.to_owned());
    }

    fn set_counters(&self, uploaded: u64, downloaded: u64) {
        let mut st = self.state.lock().unwrap();
        st.uploaded = uploaded;
        st.downloaded = downloaded;
    }

    fn simulate_unexpected_drop(&self) {
        let mut st = self.state.lock().unwrap();
        st.state = TunnelState::Disconnected;
        st.connected_at = None;
        st.uploaded = 0;
        st.downloaded = 0;
        st.revision = 0;
        st.error = None;
    }

    fn set_host_response(&self, resp: HostResponse) {
        *self.state.lock().unwrap() = resp;
    }

    fn enqueue_diagnostic_samples(&self, samples: Vec<DiagnosticConnection>) {
        let mut st = self.state.lock().unwrap();
        st.connections.extend(samples);
    }

    fn set_flows(&self, active_tcp: u64, flows: Vec<FlowRow>, partial: bool) {
        let mut st = self.state.lock().unwrap();
        st.active_tcp = active_tcp;
        st.flows = flows;
        st.partial = partial;
    }

    fn calls(&self) -> Vec<HostRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl HostBridge for FakeHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.calls.lock().unwrap().push(req.clone());
        let mut st = self.state.lock().unwrap();
        match req.action {
            HostAction::Connect => {
                st.state = TunnelState::Connected;
                st.connected_at = Some(1_700_000_000_000);
                st.revision = req.revision.unwrap_or(0);
                st.uploaded = 0;
                st.downloaded = 0;
                st.error = None;
            }
            HostAction::Reload => {
                if let Some(err) = self.fail_next_reload.lock().unwrap().take() {
                    let mut failed = st.clone();
                    failed.error = Some(err);
                    return failed;
                }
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
            HostAction::Probe => return HostResponse::default(),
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

/// Mock control-plane server for unit tests.
struct MockControlApi {
    signer: TestSigner,
    valid_token: Mutex<Option<String>>,
    revoked: Mutex<bool>,
    next_config_override: Mutex<Option<Result<ConfigApiResponse, ApiError>>>,
    current_revision: AtomicU64,
    current_yaml: Mutex<String>,
    config_ttl_secs: u64,
    clock: Arc<FakeClock>,
    reports: Mutex<Vec<TrafficReport>>,
    fail_next_reports: Mutex<VecDeque<ApiError>>,
    diagnostics_batches: Mutex<Vec<Vec<DiagnosticConnection>>>,
    logout_calls: AtomicU64,
    last_device_id: Mutex<Option<String>>,
}

impl MockControlApi {
    fn new(signer: TestSigner, clock: Arc<FakeClock>) -> Self {
        Self {
            signer,
            valid_token: Mutex::new(None),
            revoked: Mutex::new(false),
            next_config_override: Mutex::new(None),
            current_revision: AtomicU64::new(1),
            current_yaml: Mutex::new("mode: rule\nproxies: []\n".to_owned()),
            config_ttl_secs: 3600,
            clock,
            reports: Mutex::new(Vec::new()),
            fail_next_reports: Mutex::new(VecDeque::new()),
            diagnostics_batches: Mutex::new(Vec::new()),
            logout_calls: AtomicU64::new(0),
            last_device_id: Mutex::new(None),
        }
    }

    fn bump_profile(&self, rev: u64, yaml: &str) {
        self.current_revision.store(rev, Ordering::SeqCst);
        *self.current_yaml.lock().unwrap() = yaml.to_owned();
    }

    fn revoke(&self) {
        *self.revoked.lock().unwrap() = true;
    }

    fn set_next_config_override(&self, result: Result<ConfigApiResponse, ApiError>) {
        *self.next_config_override.lock().unwrap() = Some(result);
    }

    fn push_report_failure(&self, err: ApiError) {
        self.fail_next_reports.lock().unwrap().push_back(err);
    }

    fn received_reports(&self) -> Vec<TrafficReport> {
        self.reports.lock().unwrap().clone()
    }

    fn received_diagnostics(&self) -> Vec<Vec<DiagnosticConnection>> {
        self.diagnostics_batches.lock().unwrap().clone()
    }

    fn verify_token(&self, token: &str) -> Result<(), ApiError> {
        if *self.revoked.lock().unwrap() {
            return Err(ApiError::Unauthorized("token revoked".to_owned()));
        }
        let valid = self.valid_token.lock().unwrap();
        if valid.as_deref() == Some(token) {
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
        if matches!(email, "alice@example.test" | "bob@example.test")
            && password == "correct-horse-battery"
        {
            let token = format!("tok-{email}-{device_id}");
            *self.valid_token.lock().unwrap() = Some(token.clone());
            *self.revoked.lock().unwrap() = false;
            *self.last_device_id.lock().unwrap() = Some(device_id.to_owned());
            Ok(LoginApiResponse {
                token,
                account: email.to_owned(),
            })
        } else {
            Err(ApiError::Unauthorized("invalid credentials".to_owned()))
        }
    }

    fn get_config(&self, _api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError> {
        self.verify_token(token)?;
        if let Some(override_res) = self.next_config_override.lock().unwrap().take() {
            return override_res;
        }
        let device_id = self
            .last_device_id
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let rev = self.current_revision.load(Ordering::SeqCst);
        let yaml = self.current_yaml.lock().unwrap().clone();
        let expires_at = self.clock.now_secs() + self.config_ttl_secs;
        Ok(self.signer.sign_config(&device_id, rev, expires_at, &yaml))
    }

    fn post_report(
        &self,
        _api_url: &str,
        token: &str,
        report: &TrafficReport,
    ) -> Result<(), ApiError> {
        self.verify_token(token)?;
        if let Some(err) = self.fail_next_reports.lock().unwrap().pop_front() {
            return Err(err);
        }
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
        self.diagnostics_batches
            .lock()
            .unwrap()
            .push(connections.to_vec());
        Ok(())
    }

    fn logout(&self, _api_url: &str, token: &str) -> Result<(), ApiError> {
        self.logout_calls.fetch_add(1, Ordering::SeqCst);
        self.verify_token(token)?;
        *self.revoked.lock().unwrap() = true;
        Ok(())
    }
}

type Harness = (
    DingoService,
    Arc<MockControlApi>,
    Arc<FakeHostBridge>,
    Arc<MemoryStateStore>,
    Arc<MemorySecretStore>,
    Arc<FakeClock>,
);

fn make_harness(seed: u8) -> Harness {
    let signer = TestSigner::from_seed([seed; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: "11111111-2222-4333-8444-555555555555".to_owned(),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());
    let operator = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://control.example.test".to_owned(),
        config_key: pub_key,
    });

    let service = DingoService::new(
        operator,
        api.clone(),
        host.clone(),
        state_store.clone(),
        secret_store.clone(),
        clock.clone(),
    );

    (service, api, host, state_store, secret_store, clock)
}

#[test]
fn url_and_operator_config_validation() {
    assert!(validate_api_url("https://api.example.com").is_ok());
    assert!(validate_api_url("https://api.example.com/dingo").is_ok());
    assert!(validate_api_url("http://127.0.0.1:8080").is_ok());
    assert!(validate_api_url("http://localhost:8080").is_ok());
    assert!(validate_api_url("http://[::1]:8080").is_ok());

    // Reject trailing slash, non-loopback HTTP, credentials, query, unsupported schemes.
    assert!(validate_api_url("https://api.example.com/").is_err());
    assert!(validate_api_url("http://api.example.com").is_err());
    assert!(validate_api_url("https://user:pass@api.example.com").is_err());
    assert!(validate_api_url("https://api.example.com?foo=bar").is_err());
    assert!(validate_api_url("ftp://api.example.com").is_err());

    let signer = TestSigner::from_seed([7u8; 32]);
    assert!(
        parse_operator_config(Some("https://api.example.com"), Some(&signer.public_key_b64()))
            .is_configured()
    );
    assert!(!parse_operator_config(None, Some(&signer.public_key_b64())).is_configured());
    assert!(!parse_operator_config(Some("https://api.example.com"), Some("not-base64!")).is_configured());
    assert!(!parse_operator_config(Some("https://api.example.com"), Some("AAAA")).is_configured());
}

#[test]
fn ed25519_signature_device_expiry_and_rollback_verification() {
    let signer = TestSigner::from_seed([9u8; 32]);
    let wrong_signer = TestSigner::from_seed([10u8; 32]);
    let pub_key = signer.public_key_bytes();
    let device_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let now_secs = 1_700_000_000;
    let yaml = "mixed-port: 0\nmode: rule\nproxies:\n  - name: demo\n";

    // Valid signature passes.
    let valid = signer.sign_config(device_id, 3, now_secs + 600, yaml);
    assert!(
        verify_config_signature(
            &pub_key,
            device_id,
            3,
            now_secs + 600,
            yaml,
            &valid.signature
        )
        .is_ok()
    );
    let verified = validate_config_response(valid, &pub_key, device_id, now_secs, 2).unwrap();
    assert_eq!(verified.revision, 3);
    assert_eq!(verified.yaml, yaml);

    // Tampered YAML fails.
    let mut tampered = signer.sign_config(device_id, 3, now_secs + 600, yaml);
    tampered.yaml.push_str("\n# injected");
    assert!(validate_config_response(tampered, &pub_key, device_id, now_secs, 1).is_err());

    // Wrong signing key fails.
    let wrong_key = wrong_signer.sign_config(device_id, 3, now_secs + 600, yaml);
    assert!(validate_config_response(wrong_key, &pub_key, device_id, now_secs, 1).is_err());

    // Wrong deviceId fails even with valid signature for that other device.
    let other_device = signer.sign_config("other-device", 3, now_secs + 600, yaml);
    assert!(validate_config_response(other_device, &pub_key, device_id, now_secs, 1).is_err());

    // Expired config fails.
    let expired = signer.sign_config(device_id, 3, now_secs, yaml);
    assert!(validate_config_response(expired, &pub_key, device_id, now_secs, 1).is_err());

    // Rollback revision < min_revision fails.
    let rollback = signer.sign_config(device_id, 2, now_secs + 600, yaml);
    assert!(validate_config_response(rollback, &pub_key, device_id, now_secs, 3).is_err());

    // Revision 0 fails (contract requires positive integer).
    let zero_rev = signer.sign_config(device_id, 0, now_secs + 600, yaml);
    assert!(validate_config_response(zero_rev, &pub_key, device_id, now_secs, 0).is_err());
}

#[test]
fn unconfigured_mode_is_graceful_and_never_fakes_connection() {
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(
        TestSigner::from_seed([1u8; 32]),
        clock.clone(),
    ));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::default());
    let secret_store = Arc::new(MemorySecretStore::new());
    let service = DingoService::new(
        OperatorConfigState::Unconfigured("Missing DINGO_API_URL.".to_owned()),
        api,
        host.clone(),
        state_store,
        secret_store,
        clock,
    );

    let status = service.handle_request(ClientRequest::Status);
    assert!(!status.configured);
    assert_eq!(status.state, TunnelState::Disconnected);
    assert!(status.error.is_none());

    let login = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "secret".to_owned(),
    });
    assert!(!login.configured);
    assert!(login.error.as_deref().unwrap_or("").contains("DINGO_API_URL"));

    let connect = service.handle_request(ClientRequest::Connect);
    assert!(!connect.configured);
    assert_eq!(connect.state, TunnelState::Disconnected);
    assert!(connect.error.is_some());
    assert!(
        !host.calls().iter().any(|c| c.action == HostAction::Connect),
        "must not invoke host connect when unconfigured"
    );
}

#[test]
fn login_connect_live_reload_logout_and_no_secret_leakage() {
    let (service, api, host, _state_store, secret_store, _clock) = make_harness(21);

    // Invalid password rejected cleanly.
    let bad = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "wrong".to_owned(),
    });
    assert!(bad.account.is_none());
    assert!(bad.error.is_some());
    assert!(secret_store.get_token().unwrap().is_none());

    // Valid login stores token and prefetches signed config rev 1.
    let raw_json = service.handle_request_json(
        r#"{"action":"login","email":"alice@example.test","password":"correct-horse-battery"}"#,
    );
    assert!(
        !raw_json.contains("tok-") && !raw_json.contains("proxies:") && !raw_json.contains("correct-horse"),
        "snapshot JSON must never leak tokens, YAML, or passwords: {raw_json}"
    );
    let snap: Snapshot = serde_json::from_str(&raw_json).unwrap();
    assert!(snap.configured);
    assert_eq!(snap.account.as_deref(), Some("alice@example.test"));
    assert_eq!(snap.revision, 1);
    assert!(snap.error.is_none());
    assert!(secret_store.get_token().unwrap().is_some());

    // Connect forwards verified YAML + revision to host bridge.
    let connected = service.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);
    assert_eq!(connected.revision, 1);
    assert!(connected.connected_at.is_some());
    assert!(connected.error.is_none());

    // Server updates profile to revision 2 -> sync live-reloads connected tunnel.
    api.bump_profile(2, "mode: global\nproxies:\n  - name: updated\n");
    let synced = service.handle_request(ClientRequest::Sync);
    assert_eq!(synced.state, TunnelState::Connected);
    assert_eq!(synced.revision, 2);
    assert!(synced.error.is_none());
    assert!(
        host.calls()
            .iter()
            .any(|c| c.action == HostAction::Reload && c.revision == Some(2)),
        "sync while connected must send reload with revision 2"
    );

    // Logout disconnects tunnel, revokes token on server, and wipes local secrets.
    let out = service.handle_request(ClientRequest::Logout);
    assert_eq!(out.state, TunnelState::Disconnected);
    assert!(out.account.is_none());
    assert_eq!(out.revision, 0);
    assert!(out.error.is_none());
    assert!(secret_store.get_token().unwrap().is_none());
    assert!(secret_store.get_config().unwrap().is_none());
    assert_eq!(api.logout_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn revocation_on_sync_disconnects_and_purges_credentials() {
    let (service, api, host, _state_store, secret_store, clock) = make_harness(33);

    let logged_in = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert_eq!(logged_in.account.as_deref(), Some("alice@example.test"));

    let connected = service.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);

    // Operator revokes device session server-side.
    api.revoke();

    // Advance past sync interval so background status poll detects HTTP 401.
    clock.advance_ms(SYNC_INTERVAL_MS + 1_000);
    let after_poll = service.handle_request(ClientRequest::Status);

    assert_eq!(after_poll.state, TunnelState::Disconnected);
    assert!(after_poll.account.is_none());
    assert!(after_poll.error.as_deref().unwrap_or("").contains("revoked"));
    assert!(secret_store.get_token().unwrap().is_none());
    assert!(secret_store.get_config().unwrap().is_none());
    assert!(
        host.calls().iter().any(|c| c.action == HostAction::Disconnect),
        "revocation must disconnect active tunnel immediately"
    );
}

#[test]
fn rejected_signature_does_not_connect_or_overwrite_good_config() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(44);
    let rogue = TestSigner::from_seed([99u8; 32]);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });

    // Inject tampered/wrong-key response for rev 2.
    let bad_cfg = rogue.sign_config(
        "11111111-2222-4333-8444-555555555555",
        2,
        clock.now_secs() + 3600,
        "mode: rule\n",
    );
    api.set_next_config_override(Ok(bad_cfg));

    let connect = service.handle_request(ClientRequest::Connect);
    assert_eq!(connect.state, TunnelState::Disconnected);
    assert!(
        connect
            .error
            .as_deref()
            .unwrap_or("")
            .contains("signature verification failed")
    );
    assert!(!host.calls().iter().any(|c| c.action == HostAction::Connect));

    // Cached rev 1 remains intact.
    assert_eq!(connect.revision, 1);
}

#[test]
fn offline_connect_falls_back_to_reverified_cached_config_until_expiry() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(55);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });

    // Simulate temporary network outage on connect: valid cached rev 1 is still accepted.
    api.set_next_config_override(Err(ApiError::Network("offline".to_owned())));
    let connected = service.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);
    assert_eq!(connected.revision, 1);

    let _ = service.handle_request(ClientRequest::Disconnect);

    // Advance clock past config TTL (3600s) and simulate offline again: expired cache must be refused.
    clock.advance_ms(3_700 * 1000);
    api.set_next_config_override(Err(ApiError::Network("offline".to_owned())));
    let refused = service.handle_request(ClientRequest::Connect);
    assert_eq!(refused.state, TunnelState::Disconnected);
    assert!(refused.error.is_some());
    assert_eq!(
        host.calls().iter().filter(|c| c.action == HostAction::Connect).count(),
        1,
        "must not connect using expired cached config"
    );
}

#[test]
fn opt_in_aggregate_reporting_deltas_and_retry_queue() {
    let (service, api, host, state_store, _secret_store, clock) = make_harness(66);

    // Managed new login enables reporting automatically.
    let logged_in = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(logged_in.reporting);

    // Explicit opt-out stops reporting and prevents queueing/sending traffic.
    let st_off = service.handle_request(ClientRequest::Reporting { enabled: false });
    assert!(!st_off.reporting);
    let _ = service.handle_request(ClientRequest::Connect);

    host.set_counters(10_000, 20_000);
    clock.advance_ms(REPORT_INTERVAL_MS + 5_000);
    let st_off = service.handle_request(ClientRequest::Status);
    assert!(!st_off.reporting);
    assert!(api.received_reports().is_empty());
    assert!(state_store.snapshot().unwrap().pending_reports.is_empty());

    // Re-enabling mid-session starts baseline at (10_000, 20_000): prior opted-out traffic is NOT backfilled.
    let st_on = service.handle_request(ClientRequest::Reporting { enabled: true });
    assert!(st_on.reporting);

    // Simulate transient network failure on first report delivery attempt.
    api.push_report_failure(ApiError::Network("temporary failure".to_owned()));

    // Accumulate +1_500 up, +4_500 down over next report interval (~10s).
    host.set_counters(11_500, 24_500);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let _ = service.handle_request(ClientRequest::Status);

    // Report should be queued locally with exact delta after transient failure.
    let queued = state_store.snapshot().unwrap().pending_reports;
    assert_eq!(queued.len(), 1);
    let queued_id = queued[0].id.clone();
    assert_eq!(queued[0].uploaded, 1_500);
    assert_eq!(queued[0].downloaded, 4_500);
    assert_eq!(queued[0].revision, 1);

    // Accumulate final bytes and disconnect: both queued report (same UUID) and final delta flush.
    host.set_counters(12_000, 25_000);
    clock.advance_ms(5_000);
    let _ = service.handle_request(ClientRequest::Disconnect);

    let sent = api.received_reports();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].id, queued_id, "retry must preserve report UUID for idempotency");
    assert_eq!(sent[0].uploaded, 1_500);
    assert_eq!(sent[0].downloaded, 4_500);
    assert_eq!(sent[1].uploaded, 500);
    assert_eq!(sent[1].downloaded, 500);
    assert!(state_store.snapshot().unwrap().pending_reports.is_empty());
}

#[test]
fn ureq_client_roundtrip_against_loopback_http_server() {
    let signer = TestSigner::from_seed([77u8; 32]);
    let pub_key = signer.public_key_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let api_url = format!("http://{addr}");

    let expected_device = "22222222-3333-4444-8555-666666666666".to_owned();
    let device_for_srv = expected_device.clone();
    let srv_handle = thread::spawn(move || {
        // Handle 6 requests: login, login-prefetch config, connect-refresh config, diagnostics, report, logout.
        let mut saw_diagnostics = false;
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_length: usize = 0;
            let mut is_chunked = false;
            let mut user_agent_header: Option<String> = None;
            loop {
                let n = stream.read(&mut chunk).expect("read");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&raw[..end]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                && v.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            } else if k.trim().eq_ignore_ascii_case("user-agent") {
                                user_agent_header = Some(v.trim().to_owned());
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if is_chunked {
                        if raw[end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                            break;
                        }
                    } else if raw.len() >= end + content_length {
                        break;
                    }
                }
            }
            assert_eq!(
                user_agent_header.as_deref(),
                Some(dingo_native::user_agent()),
                "HTTP request must send shared runtime User-Agent"
            );
            let req = String::from_utf8_lossy(&raw);
            let first_line = req.lines().next().unwrap_or("");
            let (status, body) = if first_line.starts_with("POST /v1/login ") {
                (
                    "200 OK",
                    r#"{"token":"loopback-tok-123","account":"bob@example.test"}"#.to_owned(),
                )
            } else if first_line.starts_with("GET /v1/config ") {
                assert!(req.contains("Authorization: Bearer loopback-tok-123") || req.contains("authorization: Bearer loopback-tok-123"));
                let cfg = signer.sign_config(
                    &device_for_srv,
                    4,
                    4_100_000_000,
                    "mode: rule\nproxies: []\n",
                );
                (
                    "200 OK",
                    serde_json::json!({
                        "revision": cfg.revision,
                        "expiresAt": cfg.expires_at,
                        "deviceId": cfg.device_id,
                        "yaml": cfg.yaml,
                        "signature": cfg.signature,
                    })
                    .to_string(),
                )
            } else if first_line.starts_with("POST /v1/diagnostics ") {
                assert!(req.contains("Authorization: Bearer loopback-tok-123") || req.contains("authorization: Bearer loopback-tok-123"));
                let body_str = &req[header_end.unwrap()..];
                let parsed: serde_json::Value =
                    serde_json::from_str(body_str).expect("valid diagnostics JSON body");
                let conns = parsed["connections"].as_array().expect("connections array");
                assert_eq!(conns.len(), 1);
                assert_eq!(conns[0]["domain"].as_str(), Some("loopback.example.test"));
                assert_eq!(conns[0].as_object().unwrap().len(), 7);
                assert!(body_str.len() < 64 * 1024);
                saw_diagnostics = true;
                ("200 OK", r#"{"ok":true,"accepted":1,"duplicates":0}"#.to_owned())
            } else if first_line.starts_with("POST /v1/reports ") {
                ("200 OK", r#"{"ok":true,"duplicate":false}"#.to_owned())
            } else if first_line.starts_with("POST /v1/logout ") {
                ("200 OK", r#"{"ok":true}"#.to_owned())
            } else {
                ("404 Not Found", r#"{"error":"not found"}"#.to_owned())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        }
        assert!(saw_diagnostics, "expected POST /v1/diagnostics on loopback server");
    });

    let tmp_dir = std::env::temp_dir().join(format!("dingo-loopback-test-{}", uuid::Uuid::new_v4()));
    let state_store = Arc::new(FileStateStore::new(tmp_dir.clone()));
    state_store
        .save(&PersistedState {
            device_id: expected_device,
            ..PersistedState::default()
        })
        .unwrap();
    let secret_store = Arc::new(FileSecretStore::new(tmp_dir.clone()));
    let host = Arc::new(FakeHostBridge::new());
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));

    let service = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url,
            config_key: pub_key,
        }),
        Arc::new(UreqApiClient::new()),
        host.clone(),
        state_store,
        secret_store.clone(),
        clock.clone(),
    );

    let login = service.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "pass".to_owned(),
    });
    assert_eq!(login.account.as_deref(), Some("bob@example.test"));
    assert_eq!(login.revision, 4);
    assert!(login.error.is_none());

    let _ = service.handle_request(ClientRequest::Reporting { enabled: true });
    let _ = service.handle_request(ClientRequest::Connect);
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: 1_700_000_010_000,
        ended_at: 1_700_000_011_000,
        domain: "Loopback.Example.Test.".to_owned(),
        uploaded: 128,
        downloaded: 256,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    host.set_counters(2048, 4096);
    clock.advance_ms(REPORT_INTERVAL_MS + 100);
    let _ = service.handle_request(ClientRequest::Status);
    let out = service.handle_request(ClientRequest::Logout);
    assert!(out.account.is_none());
    assert!(out.error.is_none());
    assert!(secret_store.get_token().unwrap().is_none());

    srv_handle.join().expect("server thread");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn cached_config_tampering_on_disk_is_rejected_on_startup() {
    let signer = TestSigner::from_seed([88u8; 32]);
    let pub_key = signer.public_key_bytes();
    let device_id = "33333333-4444-4555-8666-777777777777".to_owned();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));

    let tmp_dir = std::env::temp_dir().join(format!("dingo-tamper-test-{}", uuid::Uuid::new_v4()));
    let state_store = Arc::new(FileStateStore::new(tmp_dir.clone()));
    state_store
        .save(&PersistedState {
            device_id: device_id.clone(),
            account: Some("alice@example.test".to_owned()),
            reporting: false,
            diagnostics_auto: false,
            diagnostics_opt_out: false,
            min_revision: 5,
            pending_reports: vec![],
        })
        .unwrap();

    let secret_store = Arc::new(FileSecretStore::new(tmp_dir.clone()));
    secret_store.set_token("tok-cached").unwrap();
    let signed = signer.sign_config(&device_id, 5, clock.now_secs() + 3600, "mode: rule\n");
    let tampered = VerifiedConfig {
        revision: signed.revision,
        expires_at: signed.expires_at as u64,
        device_id: signed.device_id,
        yaml: "mode: direct\n# tampered".to_owned(),
        signature: signed.signature,
    };
    secret_store.set_config(&tampered).unwrap();

    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let host = Arc::new(FakeHostBridge::new());
    let service = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        api,
        host,
        state_store,
        secret_store.clone(),
        clock,
    );

    // Tampered cached config must have been purged during startup validation.
    assert!(secret_store.get_config().unwrap().is_none());
    let snap = service.handle_request(ClientRequest::Status);
    assert_eq!(snap.revision, 0);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn unexpected_disconnect_preserves_observed_opt_in_delta() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(71);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Reporting { enabled: true });
    let _ = service.handle_request(ClientRequest::Connect);

    // Observe traffic while connected (before 10s interval expires).
    host.set_counters(3_000, 9_000);
    clock.advance_ms(4_000);
    let mid = service.handle_request(ClientRequest::Status);
    assert_eq!(mid.state, TunnelState::Connected);
    assert!(api.received_reports().is_empty());

    // Tunnel drops unexpectedly and host resets counters to 0 before next status poll.
    host.simulate_unexpected_drop();
    clock.advance_ms(2_000);
    let after_drop = service.handle_request(ClientRequest::Status);
    assert_eq!(after_drop.state, TunnelState::Disconnected);

    let sent = api.received_reports();
    assert_eq!(sent.len(), 1, "expected final observed delta to flush on unexpected drop");
    assert_eq!(sent[0].uploaded, 3_000);
    assert_eq!(sent[0].downloaded, 9_000);
}

#[test]
fn host_error_clears_autonomously_and_misconfigured_operator_surfaces_error() {
    // Misconfigured operator (non-loopback HTTP) surfaces reason even on passive status.
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let signer = TestSigner::from_seed([72u8; 32]);
    let misconfigured = parse_operator_config(Some("http://example.com"), Some(&signer.public_key_b64()));
    let svc_mis = DingoService::new(
        misconfigured,
        Arc::new(MockControlApi::new(signer, clock.clone())),
        Arc::new(FakeHostBridge::new()),
        Arc::new(MemoryStateStore::default()),
        Arc::new(MemorySecretStore::new()),
        clock,
    );
    let snap = svc_mis.handle_request(ClientRequest::Status);
    assert!(!snap.configured);
    assert!(
        snap.error.as_deref().unwrap_or("").contains("HTTPS"),
        "misconfigured operator should explain why config was rejected: {:?}",
        snap.error
    );

    // Autonomous host error recovery (e.g., deferred macOS sysext approval completing).
    let (service, _api, host, _state_store, _secret_store, _clock) = make_harness(73);
    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    host.set_host_response(HostResponse::error(
        "System extension approval required in System Settings.",
    ));
    let err_snap = service.handle_request(ClientRequest::Status);
    assert_eq!(err_snap.state, TunnelState::Error);
    assert!(err_snap.error.is_some());

    // Host clears error once user approves extension.
    host.set_host_response(HostResponse::default());
    let recovered = service.handle_request(ClientRequest::Status);
    assert_eq!(recovered.state, TunnelState::Disconnected);
    assert!(
        recovered.error.is_none(),
        "recovered host state must clear prior host error: {:?}",
        recovered.error
    );
}

#[test]
fn opt_in_session_diagnostics_upload_opt_out_reset_and_revocation() {
    let (service, api, host, _state_store, secret_store, _clock) = make_harness(75);

    // Cannot enable diagnostics before login.
    let unauth = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(!unauth.diagnostics);
    assert!(unauth.error.is_some());

    // Managed new login enables reporting + diagnostics by default without collecting pre-auth samples.
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: "00000000-0000-4000-8000-000000000000".to_owned(),
        started_at: 1_699_999_999_000,
        ended_at: 1_699_999_999_500,
        domain: "preauth.example.test".to_owned(),
        uploaded: 10,
        downloaded: 20,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let login = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(login.diagnostics);
    assert!(login.reporting);
    assert!(login.error.is_none());
    assert!(
        api.received_diagnostics().is_empty(),
        "pre-authorization diagnostic samples must never be uploaded"
    );

    // Explicitly opting out disables diagnostics and prevents uploading samples.
    let _ = service.handle_request(ClientRequest::Connect);
    let _ = service.handle_request(ClientRequest::Reporting { enabled: false });
    let opted_out = service.handle_request(ClientRequest::Diagnostics { enabled: false });
    assert!(!opted_out.diagnostics);

    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: "11111111-1111-4111-8111-111111111111".to_owned(),
        started_at: 1_700_000_001_000,
        ended_at: 1_700_000_002_000,
        domain: "ignored.example.test".to_owned(),
        uploaded: 100,
        downloaded: 200,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let _ = service.handle_request(ClientRequest::Status);
    assert!(api.received_diagnostics().is_empty());

    // Manual session opt-in via JSON action; host receives diagnostics=true immediately.
    let on_raw = service.handle_request_json(r#"{"action":"diagnostics","enabled":true}"#);
    let on_snap: Snapshot = serde_json::from_str(&on_raw).unwrap();
    assert!(on_snap.diagnostics);
    assert!(!on_snap.reporting, "diagnostics is independent of reporting");
    assert!(
        host.calls()
            .last()
            .is_some_and(|c| c.action == HostAction::Status && c.diagnostics == Some(true))
    );

    // Status monitoring uploads non-empty diagnostic batch and never leaks raw diagnostics into Snapshot JSON.
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: "22222222-2222-4222-8222-222222222222".to_owned(),
        started_at: 1_700_000_010_000,
        ended_at: 1_700_000_012_000,
        domain: "app.example.test".to_owned(),
        uploaded: 512,
        downloaded: 2048,
        route: vec!["HK-01".to_owned(), "PROXY".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let status_raw = service.handle_request_json(r#"{"action":"status"}"#);
    assert!(
        !status_raw.contains("app.example.test") && !status_raw.contains("HK-01"),
        "raw diagnostic entries must never appear in JS snapshot: {status_raw}"
    );
    let batches = api.received_diagnostics();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 1);
    assert_eq!(batches[0][0].domain, "app.example.test");

    // Opt out notifies host with diagnostics=false and discards any remaining samples (no delayed send).
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: "33333333-3333-4333-8333-333333333333".to_owned(),
        started_at: 1_700_000_020_000,
        ended_at: 1_700_000_021_000,
        domain: "dropped-on-optout.example.test".to_owned(),
        uploaded: 10,
        downloaded: 20,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let off = service.handle_request(ClientRequest::Diagnostics { enabled: false });
    assert!(!off.diagnostics);
    assert_eq!(
        api.received_diagnostics().len(),
        1,
        "must not send diagnostics after opt-out"
    );

    // Enable again (session-scoped after opt-out), then disconnect -> resets diagnostics to false.
    let re_on = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(re_on.diagnostics);
    let disc = service.handle_request(ClientRequest::Disconnect);
    assert!(!disc.diagnostics, "disconnect must clear session-scoped diagnostics");

    // Reconnect, enable diagnostics, then revoke server session -> 401 on POST /v1/diagnostics revokes locally.
    let _ = service.handle_request(ClientRequest::Connect);
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    api.revoke();
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: "44444444-4444-4444-8444-444444444444".to_owned(),
        started_at: 1_700_000_030_000,
        ended_at: 1_700_000_031_000,
        domain: "revoked.example.test".to_owned(),
        uploaded: 64,
        downloaded: 128,
        route: vec!["PROXY".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let after_revoke = service.handle_request(ClientRequest::Status);
    assert_eq!(after_revoke.state, TunnelState::Disconnected);
    assert!(after_revoke.account.is_none());
    assert!(!after_revoke.diagnostics);
    assert!(!after_revoke.reporting);
    assert!(after_revoke.error.as_deref().unwrap_or("").contains("revoked"));
    assert!(secret_store.get_token().unwrap().is_none());
}

#[test]
fn native_module_registry_exports_dingo_without_badge_demo() {
    let reg = dingo_native::registry();
    let set = nsh_core::element::description::SetDescription::of(&reg)
        .expect("expected UI set description for dingo-native");
    assert_eq!(set.specifier, "dingo-native");
    assert!(
        set.exports.iter().any(|e| e.name == "Dingo"),
        "expected Dingo in set exports: {:?}",
        set.exports
    );
    if !set.declarations.is_empty() {
        assert!(
            set.declarations.contains("Dingo")
                && set.declarations.contains("request(payload: Request): Promise<Response>")
                && set
                    .declarations
                    .contains("windowsUpdate(action: WindowsUpdateAction): Promise<WindowsUpdateResponse>")
                && set.declarations.contains("type WindowsUpdateAction = \"download\" | \"install\" | \"cleanup\"")
                && set.declarations.contains("interface WindowsUpdateResponse")
                && set.declarations.contains("action: \"status\"")
                && set.declarations.contains("kind: \"snapshot\"")
                && set.declarations.contains("NativeSnapshot"),
            "expected generated typed TypeScript declarations for Dingo.request and Dingo.windowsUpdate: {}",
            set.declarations
        );
    }

    let modules = reg.module_specs();
    let dingo = modules
        .iter()
        .find(|m| m.name == "Dingo")
        .expect("expected Dingo module to be registered");
    let req_fn = dingo
        .functions
        .iter()
        .find(|f| f.name == "request")
        .expect("expected Dingo.request function to be exported");
    assert!(req_fn.promises(), "Dingo.request must return a Promise");
    assert_eq!(
        req_fn.params.len(),
        1,
        "Dingo.request takes one typed request parameter"
    );
    let win_fn = dingo
        .functions
        .iter()
        .find(|f| f.name == "windowsUpdate")
        .expect("expected Dingo.windowsUpdate function to be exported");
    assert!(
        win_fn.promises(),
        "Dingo.windowsUpdate must return a Promise"
    );
    assert_eq!(
        win_fn.params.len(),
        1,
        "Dingo.windowsUpdate takes one typed action parameter"
    );

    assert!(
        reg.specs().is_empty() && reg.class_specs().is_empty(),
        "demo Badge component / Counter class must be removed"
    );
    assert!(
        reg.undocumented().is_empty(),
        "all exported NSH items should be documented: {:?}",
        reg.undocumented()
    );
}

#[test]
fn sha256_and_storage_scope_isolate_bundle_endpoint_and_public_key() {
    let digest = sha256(b"abc");
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let key_a = TestSigner::from_seed([11u8; 32]).public_key_bytes();
    let key_b = TestSigner::from_seed([12u8; 32]).public_key_bytes();

    let op_a1 = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://prod.example.test".to_owned(),
        config_key: key_a,
    });
    let op_a2 = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://staging.example.test".to_owned(),
        config_key: key_a,
    });
    let op_b1 = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://prod.example.test".to_owned(),
        config_key: key_b,
    });

    let scope_bundle1_a1 = StorageScope::new("com.example.dingo", &op_a1);
    let scope_bundle2_a1 = StorageScope::new("com.acme.dingo.beta", &op_a1);
    let scope_bundle1_a2 = StorageScope::new("com.example.dingo", &op_a2);
    let scope_bundle1_b1 = StorageScope::new("com.example.dingo", &op_b1);

    // Distinct bundles with identical operator config must not share Keychain service or dir.
    assert_ne!(
        scope_bundle1_a1.keychain_service(),
        scope_bundle2_a1.keychain_service()
    );
    // Distinct endpoints with identical bundle + public key must not share credentials.
    assert_ne!(
        scope_bundle1_a1.keychain_service(),
        scope_bundle1_a2.keychain_service()
    );
    assert_ne!(
        scope_bundle1_a1.token_account(),
        scope_bundle1_a2.token_account()
    );
    // Distinct public keys with identical bundle + endpoint must not share credentials.
    assert_ne!(
        scope_bundle1_a1.keychain_service(),
        scope_bundle1_b1.keychain_service()
    );
    assert_ne!(
        scope_bundle1_a1.config_account(),
        scope_bundle1_b1.config_account()
    );

    // Scoped filesystem stores under the same base dir remain completely isolated.
    let tmp_dir = std::env::temp_dir().join(format!("dingo-scope-test-{}", uuid::Uuid::new_v4()));
    let sec_1 = FileSecretStore::new_scoped(tmp_dir.clone(), &scope_bundle1_a1);
    let sec_2 = FileSecretStore::new_scoped(tmp_dir.clone(), &scope_bundle2_a1);
    let sec_3 = FileSecretStore::new_scoped(tmp_dir.clone(), &scope_bundle1_a2);
    let sec_4 = FileSecretStore::new_scoped(tmp_dir.clone(), &scope_bundle1_b1);

    sec_1.set_token("tok-1").unwrap();
    sec_2.set_token("tok-2").unwrap();
    sec_3.set_token("tok-3").unwrap();
    sec_4.set_token("tok-4").unwrap();

    assert_eq!(sec_1.get_token().unwrap().as_deref(), Some("tok-1"));
    assert_eq!(sec_2.get_token().unwrap().as_deref(), Some("tok-2"));
    assert_eq!(sec_3.get_token().unwrap().as_deref(), Some("tok-3"));
    assert_eq!(sec_4.get_token().unwrap().as_deref(), Some("tok-4"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Fault-injecting wrapper around `MemorySecretStore` and `MemoryStateStore` to verify
/// transient read failures (e.g., locked Keychain) never erase credentials or state.
struct FaultySecretStore {
    inner: MemorySecretStore,
    fail_token_read: AtomicBool,
    fail_config_read: AtomicBool,
    delete_token_calls: AtomicU64,
    delete_config_calls: AtomicU64,
}

impl FaultySecretStore {
    fn new() -> Self {
        Self {
            inner: MemorySecretStore::new(),
            fail_token_read: AtomicBool::new(false),
            fail_config_read: AtomicBool::new(false),
            delete_token_calls: AtomicU64::new(0),
            delete_config_calls: AtomicU64::new(0),
        }
    }
}

impl SecretStore for FaultySecretStore {
    fn get_token(&self) -> Result<Option<String>, String> {
        if self.fail_token_read.load(Ordering::SeqCst) {
            return Err("Keychain read failed (OSStatus -25308): Keychain locked".to_owned());
        }
        self.inner.get_token()
    }
    fn set_token(&self, token: &str) -> Result<(), String> {
        self.inner.set_token(token)
    }
    fn delete_token(&self) -> Result<(), String> {
        self.delete_token_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_token()
    }
    fn get_config(&self) -> Result<Option<VerifiedConfig>, String> {
        if self.fail_config_read.load(Ordering::SeqCst) {
            return Err("Keychain read failed (OSStatus -25308): Keychain locked".to_owned());
        }
        self.inner.get_config()
    }
    fn set_config(&self, config: &VerifiedConfig) -> Result<(), String> {
        self.inner.set_config(config)
    }
    fn delete_config(&self) -> Result<(), String> {
        self.delete_config_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_config()
    }
}

struct FaultyStateStore {
    inner: MemoryStateStore,
    fail_load: AtomicBool,
    save_calls: AtomicU64,
}

impl FaultyStateStore {
    fn new(initial: PersistedState) -> Self {
        Self {
            inner: MemoryStateStore::new(initial),
            fail_load: AtomicBool::new(false),
            save_calls: AtomicU64::new(0),
        }
    }
}

impl StateStore for FaultyStateStore {
    fn load(&self) -> Result<PersistedState, String> {
        if self.fail_load.load(Ordering::SeqCst) {
            return Err("Failed to read state.json: permission denied".to_owned());
        }
        self.inner.load()
    }
    fn save(&self, state: &PersistedState) -> Result<(), String> {
        self.save_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.save(state)
    }
    fn load_hours(&self, account: &str) -> Result<Vec<Hour>, String> {
        self.inner.load_hours(account)
    }
    fn save_hours(&self, account: &str, hours: &[Hour]) -> Result<(), String> {
        self.inner.save_hours(account, hours)
    }
}

#[test]
fn storage_read_failures_preserve_credentials_and_recover_without_erasing() {
    let signer = TestSigner::from_seed([81u8; 32]);
    let pub_key = signer.public_key_bytes();
    let device_id = "44444444-5555-4666-8777-888888888888".to_owned();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let signed = signer.sign_config(&device_id, 3, clock.now_secs() + 3600, "mode: rule\n");
    let valid_cfg = VerifiedConfig {
        revision: signed.revision,
        expires_at: signed.expires_at as u64,
        device_id: signed.device_id,
        yaml: signed.yaml,
        signature: signed.signature,
    };

    // Case A: Keychain token & config reads fail at startup while state.json has signed-in account.
    let state_store = Arc::new(FaultyStateStore::new(PersistedState {
        device_id: device_id.clone(),
        account: Some("alice@example.test".to_owned()),
        reporting: false,
        diagnostics_auto: false,
        diagnostics_opt_out: false,
        min_revision: 3,
        pending_reports: vec![],
    }));
    let secret_store = Arc::new(FaultySecretStore::new());
    secret_store.inner.set_token("tok-preserved").unwrap();
    secret_store.inner.set_config(&valid_cfg).unwrap();
    secret_store.fail_token_read.store(true, Ordering::SeqCst);
    secret_store.fail_config_read.store(true, Ordering::SeqCst);

    let api = Arc::new(MockControlApi::new(
        TestSigner::from_seed([81u8; 32]),
        clock.clone(),
    ));
    *api.valid_token.lock().unwrap() = Some("tok-preserved".to_owned());
    *api.last_device_id.lock().unwrap() = Some(device_id.clone());
    api.bump_profile(3, "mode: rule\n");

    let service = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        api.clone(),
        Arc::new(FakeHostBridge::new()),
        state_store.clone(),
        secret_store.clone(),
        clock.clone(),
    );

    // Must NOT erase persisted account, token, or cached config when Keychain is locked.
    assert_eq!(
        state_store.inner.snapshot().unwrap().account.as_deref(),
        Some("alice@example.test")
    );
    assert_eq!(state_store.save_calls.load(Ordering::SeqCst), 0);
    assert_eq!(secret_store.delete_token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(secret_store.delete_config_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        secret_store.inner.get_token().unwrap().as_deref(),
        Some("tok-preserved")
    );
    assert!(secret_store.inner.get_config().unwrap().is_some());

    let locked_snap = service.handle_request(ClientRequest::Status);
    assert!(
        locked_snap
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Keychain locked"),
        "expected Keychain error surfaced: {:?}",
        locked_snap.error
    );

    // Unlock Keychain -> next status seamlessly recovers token and cached config.
    secret_store.fail_token_read.store(false, Ordering::SeqCst);
    secret_store.fail_config_read.store(false, Ordering::SeqCst);
    let recovered = service.handle_request(ClientRequest::Status);
    assert_eq!(recovered.account.as_deref(), Some("alice@example.test"));
    assert_eq!(recovered.revision, 3);
    assert!(recovered.error.is_none(), "unexpected error: {:?}", recovered.error);

    let connected = service.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);
    assert_eq!(connected.revision, 3);

    // Case B: state.json load fails at startup while Keychain has valid token & config -> must NOT delete Keychain items!
    let failing_state = Arc::new(FaultyStateStore::new(PersistedState {
        device_id: device_id.clone(),
        account: Some("alice@example.test".to_owned()),
        reporting: false,
        diagnostics_auto: false,
        diagnostics_opt_out: false,
        min_revision: 3,
        pending_reports: vec![],
    }));
    failing_state.fail_load.store(true, Ordering::SeqCst);
    let secret_store_b = Arc::new(FaultySecretStore::new());
    secret_store_b.inner.set_token("tok-preserved").unwrap();
    secret_store_b.inner.set_config(&valid_cfg).unwrap();

    let svc_b = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        api,
        Arc::new(FakeHostBridge::new()),
        failing_state.clone(),
        secret_store_b.clone(),
        clock,
    );
    assert_eq!(secret_store_b.delete_token_calls.load(Ordering::SeqCst), 0);
    assert_eq!(secret_store_b.delete_config_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        secret_store_b.inner.get_token().unwrap().as_deref(),
        Some("tok-preserved")
    );
    assert!(secret_store_b.inner.get_config().unwrap().is_some());

    // Recover state.json -> service recovers full session cleanly.
    failing_state.fail_load.store(false, Ordering::SeqCst);
    let rec_b = svc_b.handle_request(ClientRequest::Status);
    assert_eq!(rec_b.account.as_deref(), Some("alice@example.test"));
    assert_eq!(rec_b.revision, 3);
    assert!(rec_b.error.is_none());
}

#[test]
fn expires_at_and_revision_sent_on_connect_reload_and_status_renewal() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(82);

    // Before login, status must NOT send expiresAt or revision.
    let _ = service.handle_request(ClientRequest::Status);
    let pre_login_status = host.calls().pop().unwrap();
    assert_eq!(pre_login_status.action, HostAction::Status);
    assert_eq!(pre_login_status.revision, None);
    assert_eq!(pre_login_status.expires_at, None);

    // Login + Connect -> connect sends revision + expiresAt unix seconds.
    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let expected_exp_1 = clock.now_secs() + 3600;
    let _ = service.handle_request(ClientRequest::Connect);
    let connect_call = host
        .calls()
        .into_iter()
        .find(|c| c.action == HostAction::Connect)
        .expect("connect call");
    assert_eq!(connect_call.revision, Some(1));
    assert_eq!(connect_call.expires_at, Some(expected_exp_1));

    // Normal status poll while signed & valid sends matching revision + expiresAt.
    let _ = service.handle_request(ClientRequest::Status);
    let status_call = host.calls().pop().unwrap();
    assert_eq!(status_call.action, HostAction::Status);
    assert_eq!(status_call.revision, Some(1));
    assert_eq!(status_call.expires_at, Some(expected_exp_1));

    // Advance into expiry refresh lead window (same rev 1, same YAML, server mints extended expiresAt):
    // background sync must immediately renew extension's deadline via status IPC.
    clock.advance_ms((3600 - EXPIRY_REFRESH_LEAD_SECS + 30) * 1000);
    let expected_renewed_exp = clock.now_secs() + 3600;
    let _ = service.handle_request(ClientRequest::Status);
    let last_status = host.calls().pop().unwrap();
    assert_eq!(last_status.action, HostAction::Status);
    assert_eq!(last_status.revision, Some(1));
    assert_eq!(last_status.expires_at, Some(expected_renewed_exp));

    // Server bumps profile to rev 2 -> reload sends new revision + expiresAt.
    clock.advance_ms(10_000);
    api.bump_profile(2, "mode: global\nproxies: []\n");
    let expected_exp_2 = clock.now_secs() + 3600;
    let synced = service.handle_request(ClientRequest::Sync);
    assert_eq!(synced.revision, 2);
    let reload_call = host
        .calls()
        .into_iter()
        .rev()
        .find(|c| c.action == HostAction::Reload)
        .expect("reload call");
    assert_eq!(reload_call.revision, Some(2));
    assert_eq!(reload_call.expires_at, Some(expected_exp_2));
}

#[test]
fn failed_reload_preserves_valid_cached_applied_config_and_revision() {
    let (service, api, host, state_store, secret_store, _clock) = make_harness(83);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);
    let original_cfg = secret_store.get_config().unwrap().expect("cached rev 1");
    assert_eq!(original_cfg.revision, 1);

    // Server publishes rev 2, but extension rejects reload (keeping rev 1 active).
    api.bump_profile(2, "broken-yaml-rejected-by-engine\n");
    host.set_fail_next_reload("Engine rejected configuration YAML");

    let failed_sync = service.handle_request(ClientRequest::Sync);
    assert_eq!(failed_sync.state, TunnelState::Connected);
    assert_eq!(failed_sync.revision, 1, "applied revision must remain 1");
    assert!(
        failed_sync
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Engine rejected")
    );

    // Secret store and anti-rollback floor must preserve valid applied rev 1 (NOT rev 2).
    let stored_after = secret_store.get_config().unwrap().expect("rev 1 preserved");
    assert_eq!(stored_after.revision, 1);
    assert_eq!(stored_after.yaml, original_cfg.yaml);
    assert_eq!(state_store.snapshot().unwrap().min_revision, 1);

    // Disconnecting and reconnecting offline still succeeds using the preserved valid rev 1.
    let _ = service.handle_request(ClientRequest::Disconnect);
    api.set_next_config_override(Err(ApiError::Network("offline".to_owned())));
    let reconnected = service.handle_request(ClientRequest::Connect);
    assert_eq!(reconnected.state, TunnelState::Connected);
    assert_eq!(reconnected.revision, 1);
}

#[test]
fn active_config_expiry_disconnects_and_rollback_is_rejected() {
    let (service, api, host, state_store, secret_store, clock) = make_harness(84);

    api.bump_profile(5, "mode: rule\nproxies: []\n");
    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let connected = service.handle_request(ClientRequest::Connect);
    assert_eq!(connected.state, TunnelState::Connected);
    assert_eq!(connected.revision, 5);

    // Rollback attack: server returns validly signed rev 4 while min_revision is 5 -> rejected!
    let rolled_back = api.signer.sign_config(
        "11111111-2222-4333-8444-555555555555",
        4,
        clock.now_secs() + 3600,
        "mode: direct\n",
    );
    api.set_next_config_override(Ok(rolled_back));
    let after_rollback = service.handle_request(ClientRequest::Sync);
    assert_eq!(after_rollback.state, TunnelState::Connected);
    assert_eq!(after_rollback.revision, 5);
    assert!(
        after_rollback
            .error
            .as_deref()
            .unwrap_or("")
            .contains("older than the last accepted revision 5")
    );
    assert_eq!(secret_store.get_config().unwrap().unwrap().revision, 5);

    // Advance past config TTL (3600s) while server is offline: status poll must attempt renewal,
    // fail, disconnect the active tunnel, purge expired cache, and surface expiry error.
    // Opt out of auto-diagnostics first to verify session-scoped diagnostics clears on expiry disconnect.
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: false });
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    clock.advance_ms(3_700 * 1000);
    api.set_next_config_override(Err(ApiError::Network("offline".to_owned())));

    let expired = service.handle_request(ClientRequest::Status);
    assert_eq!(expired.state, TunnelState::Disconnected);
    assert!(!expired.diagnostics, "expiry disconnect must clear session-scoped diagnostics");
    assert!(
        expired
            .error
            .as_deref()
            .unwrap_or("")
            .contains("expired"),
        "expected expiry error, got: {:?}",
        expired.error
    );
    assert!(secret_store.get_config().unwrap().is_none());
    assert!(
        host.calls().iter().any(|c| c.action == HostAction::Disconnect),
        "expired active tunnel must be disconnected"
    );
    // And status call after expiry must NOT have sent expired expiresAt to host.
    let status_before_disconnect = host
        .calls()
        .into_iter()
        .rev()
        .find(|c| c.action == HostAction::Status)
        .unwrap();
    assert_eq!(status_before_disconnect.expires_at, None);

    // Startup rollback check: validly signed rev 3 cached on disk when persisted min_revision == 5
    // must be rejected and purged on startup.
    let rev3 = api.signer.sign_config(
        "11111111-2222-4333-8444-555555555555",
        3,
        clock.now_secs() + 3600,
        "mode: rule\n",
    );
    secret_store
        .set_config(&VerifiedConfig {
            revision: rev3.revision,
            expires_at: rev3.expires_at as u64,
            device_id: rev3.device_id,
            yaml: rev3.yaml,
            signature: rev3.signature,
        })
        .unwrap();
    assert_eq!(state_store.snapshot().unwrap().min_revision, 5);

    let restarted = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: api.signer.public_key_bytes(),
        }),
        api.clone(),
        Arc::new(FakeHostBridge::new()),
        state_store,
        secret_store.clone(),
        clock,
    );
    assert!(
        secret_store.get_config().unwrap().is_none(),
        "rolled-back cached config must be purged on startup"
    );
    api.set_next_config_override(Err(ApiError::Network("offline".to_owned())));
    let snap = restarted.handle_request(ClientRequest::Status);
    assert_eq!(snap.revision, 0);
}

#[test]
fn diagnostics_filters_disallowed_fields_caps_batch_and_resets_across_disconnecting() {
    let (service, api, host, _state_store, _secret_store, _clock) = make_harness(85);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: true });

    // Confirm deserializing host JSON with extra sensitive fields drops unknown fields cleanly.
    let raw_host_json = r#"{
        "state": "connected",
        "uploaded": 100,
        "downloaded": 200,
        "connectedAt": 1700000000000,
        "revision": 1,
        "connections": [{
            "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "startedAt": 1700000001000,
            "endedAt": 1700000002000,
            "domain": "API.Example.TEST.",
            "uploaded": 50,
            "downloaded": 60,
            "route": [" HK-01 ", "PROXY"],
            "notes": "secret-internal-note",
            "url": "https://api.example.test/private?token=xyz",
            "srcIp": "192.168.1.5"
        }]
    }"#;
    let parsed_host: HostResponse = serde_json::from_str(raw_host_json).unwrap();
    let wire_json = serde_json::to_string(&DiagnosticsApiRequest {
        connections: &parsed_host.connections,
    })
    .unwrap();
    assert!(!wire_json.contains("secret-internal-note"));
    assert!(!wire_json.contains("token=xyz"));
    assert!(!wire_json.contains("192.168.1.5"));

    // Enqueue mix of invalid records (IP literal, URL, port, bad UUID, bad route, inverted time)
    // plus 40 valid records (must split into <=32 batches and strictly <64 KiB each).
    let mut mixed = vec![
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 1000,
            ended_at: 2000,
            domain: "1.2.3.4".to_owned(),
            uploaded: 1,
            downloaded: 2,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 1000,
            ended_at: 2000,
            domain: "https://example.test/secret".to_owned(),
            uploaded: 1,
            downloaded: 2,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        DiagnosticConnection {
            id: "not-a-uuid".to_owned(),
            started_at: 1000,
            ended_at: 2000,
            domain: "good.example.test".to_owned(),
            uploaded: 1,
            downloaded: 2,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 5000,
            ended_at: 1000,
            domain: "good.example.test".to_owned(),
            uploaded: 1,
            downloaded: 2,
            route: vec!["DIRECT".to_owned()],
            ..DiagnosticConnection::default()
        },
        DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 1000,
            ended_at: 2000,
            domain: "good.example.test".to_owned(),
            uploaded: 1,
            downloaded: 2,
            route: vec!["203.0.113.5:443".to_owned()],
            ..DiagnosticConnection::default()
        },
    ];
    for i in 0..40 {
        mixed.push(DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: 1_700_000_000_000 + i * 100,
            ended_at: 1_700_000_000_050 + i * 100,
            domain: format!("Host-{i}.Example.TEST."),
            uploaded: 100 + i,
            downloaded: 200 + i,
            route: vec![" HK-01 ".to_owned(), "PROXY".to_owned()],
            ..DiagnosticConnection::default()
        });
    }
    host.enqueue_diagnostic_samples(mixed);

    let snap_raw = service.handle_request_json(r#"{"action":"status"}"#);
    assert!(!snap_raw.contains("host-0.example.test"));

    let batches = api.received_diagnostics();
    assert_eq!(batches.len(), 2, "40 valid records must split into 32 + 8");
    assert_eq!(batches[0].len(), MAX_DIAGNOSTIC_BATCH);
    assert_eq!(batches[1].len(), 8);
    assert_eq!(batches[0][0].domain, "host-0.example.test");
    assert_eq!(batches[0][0].route, vec!["HK-01", "PROXY"]);
    for batch in &batches {
        let payload = serde_json::to_vec(&DiagnosticsApiRequest { connections: batch }).unwrap();
        assert!(payload.len() <= MAX_DIAGNOSTIC_PAYLOAD_BYTES);
    }

    // Multi-step disconnect for session-scoped diagnostics (after disabling managed auto-diagnostics):
    // Connected -> Disconnecting -> Disconnected must clear session-scoped diagnostics.
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: false });
    let _ = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    host.set_host_response(HostResponse {
        state: TunnelState::Disconnecting,
        connected_at: Some(1_700_000_000_000),
        revision: 1,
        ..HostResponse::default()
    });
    let _ = service.handle_request(ClientRequest::Status);
    host.set_host_response(HostResponse::default());
    let after_disc = service.handle_request(ClientRequest::Status);
    assert_eq!(after_disc.state, TunnelState::Disconnected);
    assert!(
        !after_disc.diagnostics,
        "Connected -> Disconnecting -> Disconnected must reset session diagnostics"
    );
}

struct GatedHostBridge {
    inner: FakeHostBridge,
    gate: Arc<(Mutex<(bool, bool)>, Condvar)>, // (entered_connect, release_connect)
}

impl HostBridge for GatedHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        if req.action == HostAction::Connect {
            let (lock, cvar) = &*self.gate;
            let mut st = lock.lock().unwrap();
            st.0 = true;
            cvar.notify_all();
            while !st.1 {
                st = cvar.wait(st).unwrap();
            }
        }
        self.inner.request(req)
    }
}

#[test]
fn service_serializes_mutations_and_avoids_queued_status_backlog() {
    let signer = TestSigner::from_seed([86u8; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let host = Arc::new(GatedHostBridge {
        inner: FakeHostBridge::new(),
        gate: gate.clone(),
    });
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: "55555555-6666-4777-8888-999999999999".to_owned(),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());

    let service = Arc::new(DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        api,
        host.clone(),
        state_store,
        secret_store.clone(),
        clock,
    ));

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });

    // Launch slow Connect on worker thread 1 and wait until it enters HostBridge::request("connect").
    let svc_connect = service.clone();
    let connect_thread = thread::spawn(move || svc_connect.handle_request(ClientRequest::Connect));
    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        while !st.0 {
            st = cvar.wait(st).unwrap();
        }
    }

    let calls_before_status = host.inner.calls().len();

    // Fire 10 concurrent Status polls while Connect is blocked -> must return immediately
    // without blocking or queuing host status calls.
    let start = Instant::now();
    for _ in 0..10 {
        let snap = service.handle_request(ClientRequest::Status);
        assert_eq!(snap.account.as_deref(), Some("alice@example.test"));
    }
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "status polls must not queue behind slow connect"
    );
    assert_eq!(
        host.inner.calls().len(),
        calls_before_status,
        "status polls while op_lock is busy must not pile up host IPC calls"
    );

    // Launch Logout concurrently while Connect is still blocked: Logout must serialize AFTER
    // Connect so Connect cannot leave a connected tunnel after Logout finishes.
    let svc_logout = service.clone();
    let logout_thread = thread::spawn(move || svc_logout.handle_request(ClientRequest::Logout));
    thread::sleep(Duration::from_millis(30));
    assert!(
        !logout_thread.is_finished(),
        "logout must wait for in-flight connect instead of racing it"
    );

    // Release Connect -> Connect finishes, then Logout runs cleanly and disconnects.
    {
        let (lock, cvar) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cvar.notify_all();
    }

    let _connect_snap = connect_thread.join().unwrap();
    let logout_snap = logout_thread.join().unwrap();
    assert_eq!(logout_snap.state, TunnelState::Disconnected);
    assert!(logout_snap.account.is_none());
    assert!(secret_store.get_token().unwrap().is_none());

    // Final status reflects Disconnected + signed out (no zombie tunnel).
    let final_snap = service.handle_request(ClientRequest::Status);
    assert_eq!(final_snap.state, TunnelState::Disconnected);
    assert!(final_snap.account.is_none());
}

#[test]
fn reporting_consent_resets_across_auth_boundaries_and_preserves_same_account_recovery() {
    let (service, api, host, state_store, _secret_store, clock) = make_harness(87);

    // 1. Unauthenticated opt-in must be rejected without persisting consent.
    let unauth = service.handle_request(ClientRequest::Reporting { enabled: true });
    assert!(!unauth.reporting);
    assert!(unauth.error.is_some());
    assert!(!state_store.snapshot().unwrap().reporting);

    // 2. Online logout flushes the final authorized delta, then clears reporting + diagnostics and queue.
    let alice_login = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(alice_login.reporting);
    assert!(alice_login.diagnostics);
    let _ = service.handle_request(ClientRequest::Connect);
    host.set_counters(1_200, 3_400);
    clock.advance_ms(4_000);
    let _ = service.handle_request(ClientRequest::Status);
    assert!(api.received_reports().is_empty());

    let out = service.handle_request(ClientRequest::Logout);
    assert!(out.account.is_none());
    assert!(!out.reporting);
    assert!(!out.diagnostics);
    let flushed = api.received_reports();
    assert_eq!(
        flushed.len(),
        1,
        "online logout must preserve final authorized summary flush"
    );
    assert_eq!(flushed[0].uploaded, 1_200);
    assert_eq!(flushed[0].downloaded, 3_400);
    let after_logout = state_store.snapshot().unwrap();
    assert!(!after_logout.reporting);
    assert!(!after_logout.diagnostics_auto);
    assert!(after_logout.pending_reports.is_empty());

    // Next managed account login enables reporting + diagnostics by default for its own traffic,
    // without carrying over any of the prior account's pending reports.
    let bob_login = service.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert_eq!(bob_login.account.as_deref(), Some("bob@example.test"));
    assert!(bob_login.reporting);
    assert!(bob_login.diagnostics);
    let _ = service.handle_request(ClientRequest::Connect);
    host.set_counters(5_000, 6_000);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(api.received_reports().len(), 2);

    // 3. Revocation (HTTP 401) clears reporting, diagnostics_auto, and queued pending reports.
    api.push_report_failure(ApiError::Network("temporary failure".to_owned()));
    host.set_counters(5_500, 6_800);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(state_store.snapshot().unwrap().pending_reports.len(), 1);

    api.revoke();
    let revoked = service.handle_request(ClientRequest::Sync);
    assert!(revoked.account.is_none());
    assert!(!revoked.reporting);
    assert!(!revoked.diagnostics);
    let after_revoke = state_store.snapshot().unwrap();
    assert!(!after_revoke.reporting);
    assert!(!after_revoke.diagnostics_auto);
    assert!(after_revoke.pending_reports.is_empty());

    // 4. Direct account switch clears prior account's queued reports and resets session state.
    let alice_relogin = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(alice_relogin.reporting);
    assert!(alice_relogin.diagnostics);
    let _ = service.handle_request(ClientRequest::Connect);
    api.push_report_failure(ApiError::Network("offline".to_owned()));
    host.set_counters(900, 1_100);
    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(state_store.snapshot().unwrap().pending_reports.len(), 1);

    let switched = service.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert_eq!(switched.account.as_deref(), Some("bob@example.test"));
    assert!(switched.reporting);
    assert!(switched.diagnostics);
    let after_switch = state_store.snapshot().unwrap();
    assert!(after_switch.reporting);
    assert!(after_switch.diagnostics_auto);
    assert!(
        after_switch.pending_reports.is_empty(),
        "switching accounts must discard prior account's queued reports"
    );

    // 5. Same-account restart & transient Keychain failure preserve consent, while missing credentials clear it.
    let signer = TestSigner::from_seed([88u8; 32]);
    let pub_key = signer.public_key_bytes();
    let device_id = "66666666-7777-4888-8999-aaaaaaaaaaaa".to_owned();
    let r_clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let r_api = Arc::new(MockControlApi::new(signer, r_clock.clone()));
    *r_api.valid_token.lock().unwrap() = Some("tok-alice-keep".to_owned());
    *r_api.last_device_id.lock().unwrap() = Some(device_id.clone());

    let sample_report = TrafficReport {
        id: uuid::Uuid::new_v4().to_string(),
        revision: 1,
        started_at: 1_700_000_000_000,
        ended_at: 1_700_000_060_000,
        uploaded: 256,
        downloaded: 512,
    };
    let persisted_with_consent = PersistedState {
        device_id: device_id.clone(),
        account: Some("alice@example.test".to_owned()),
        reporting: true,
        diagnostics_auto: true,
        diagnostics_opt_out: false,
        min_revision: 1,
        pending_reports: vec![sample_report.clone()],
    };

    // 5a. Normal same-account restart preserves reporting consent and pending reports.
    let normal_state = Arc::new(FaultyStateStore::new(persisted_with_consent.clone()));
    let normal_secrets = Arc::new(FaultySecretStore::new());
    normal_secrets.inner.set_token("tok-alice-keep").unwrap();
    let normal_svc = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        r_api.clone(),
        Arc::new(FakeHostBridge::new()),
        normal_state.clone(),
        normal_secrets,
        r_clock.clone(),
    );
    assert!(normal_state.inner.snapshot().unwrap().reporting);
    assert_eq!(
        normal_state.inner.snapshot().unwrap().pending_reports.len(),
        1
    );
    let normal_snap = normal_svc.handle_request(ClientRequest::Status);
    assert_eq!(normal_snap.account.as_deref(), Some("alice@example.test"));
    assert!(normal_snap.reporting);
    assert_eq!(r_api.received_reports().len(), 1);

    // 5b. Transient Keychain lock does NOT erase consent; unlocking recovers it.
    let locked_state = Arc::new(FaultyStateStore::new(persisted_with_consent.clone()));
    let locked_secrets = Arc::new(FaultySecretStore::new());
    locked_secrets.inner.set_token("tok-alice-keep").unwrap();
    locked_secrets.fail_token_read.store(true, Ordering::SeqCst);
    let locked_svc = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        r_api.clone(),
        Arc::new(FakeHostBridge::new()),
        locked_state.clone(),
        locked_secrets.clone(),
        r_clock.clone(),
    );
    assert_eq!(locked_state.save_calls.load(Ordering::SeqCst), 0);
    assert!(locked_state.inner.snapshot().unwrap().reporting);
    assert_eq!(
        locked_state.inner.snapshot().unwrap().pending_reports.len(),
        1
    );
    locked_secrets.fail_token_read.store(false, Ordering::SeqCst);
    let unlocked_snap = locked_svc.handle_request(ClientRequest::Status);
    assert_eq!(unlocked_snap.account.as_deref(), Some("alice@example.test"));
    assert!(unlocked_snap.reporting);
    assert!(unlocked_snap.error.is_none());

    // 5c. Cleanly missing token at startup clears account, reporting consent, and pending reports.
    let missing_state = Arc::new(FaultyStateStore::new(persisted_with_consent.clone()));
    let missing_secrets = Arc::new(FaultySecretStore::new());
    let missing_svc = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        r_api.clone(),
        Arc::new(FakeHostBridge::new()),
        missing_state.clone(),
        missing_secrets,
        r_clock.clone(),
    );
    let after_missing = missing_state.inner.snapshot().unwrap();
    assert!(after_missing.account.is_none());
    assert!(!after_missing.reporting);
    assert!(after_missing.pending_reports.is_empty());
    assert!(!missing_svc.handle_request(ClientRequest::Status).reporting);

    // 5d. Keychain unlocks later to reveal missing token -> recovery clears reporting & queue too.
    let delayed_missing_state = Arc::new(FaultyStateStore::new(persisted_with_consent));
    let delayed_missing_secrets = Arc::new(FaultySecretStore::new());
    delayed_missing_secrets
        .fail_token_read
        .store(true, Ordering::SeqCst);
    let delayed_svc = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        r_api,
        Arc::new(FakeHostBridge::new()),
        delayed_missing_state.clone(),
        delayed_missing_secrets.clone(),
        r_clock,
    );
    assert!(delayed_missing_state.inner.snapshot().unwrap().reporting);
    delayed_missing_secrets
        .fail_token_read
        .store(false, Ordering::SeqCst);
    let delayed_snap = delayed_svc.handle_request(ClientRequest::Status);
    assert!(delayed_snap.account.is_none());
    assert!(!delayed_snap.reporting);
    let after_delayed = delayed_missing_state.inner.snapshot().unwrap();
    assert!(after_delayed.account.is_none());
    assert!(!after_delayed.reporting);
    assert!(!after_delayed.diagnostics_auto);
    assert!(after_delayed.pending_reports.is_empty());
}

#[test]
fn managed_login_auto_reporting_and_diagnostics_across_subsequent_sessions_and_restart() {
    let signer = TestSigner::from_seed([91u8; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: "77777777-1111-4222-8333-444444444444".to_owned(),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());
    let operator = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://control.example.test".to_owned(),
        config_key: pub_key,
    });

    let service = DingoService::new(
        operator.clone(),
        api.clone(),
        host.clone(),
        state_store.clone(),
        secret_store.clone(),
        clock.clone(),
    );

    assert_eq!(REPORT_INTERVAL_MS, 10_000);

    // 1. New login automatically enables reporting + diagnostics, with zero pre-auth data sent.
    let login = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(login.reporting);
    assert!(login.diagnostics);
    assert!(api.received_reports().is_empty());
    assert!(api.received_diagnostics().is_empty());

    // 2. Session 1: Connect passes diagnostics=true; ~10s intervals flush when traffic moves, idle sends none.
    let conn1 = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn1.state, TunnelState::Connected);
    assert!(conn1.diagnostics);
    assert!(
        host.calls()
            .iter()
            .rev()
            .find(|c| c.action == HostAction::Connect)
            .is_some_and(|c| c.diagnostics == Some(true))
    );

    // Idle 10s with 0 bytes -> no report emitted.
    clock.advance_ms(REPORT_INTERVAL_MS);
    let _ = service.handle_request(ClientRequest::Status);
    assert!(api.received_reports().is_empty());

    // First 10s interval with traffic + diagnostic connection.
    host.set_counters(1_000, 4_000);
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: clock.now_ms() - 500,
        ended_at: clock.now_ms(),
        domain: "session1.example.test".to_owned(),
        uploaded: 1_000,
        downloaded: 4_000,
        route: vec!["AI 服务".to_owned(), "JP-01".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    clock.advance_ms(REPORT_INTERVAL_MS);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(api.received_reports().len(), 1);
    assert_eq!(api.received_reports()[0].uploaded, 1_000);
    assert_eq!(api.received_reports()[0].downloaded, 4_000);
    assert_eq!(api.received_diagnostics().len(), 1);
    assert_eq!(
        api.received_diagnostics()[0][0].domain,
        "session1.example.test"
    );

    // Second consecutive 10s interval flushes immediately (no 15s throttle lag).
    host.set_counters(1_600, 5_500);
    clock.advance_ms(REPORT_INTERVAL_MS);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(api.received_reports().len(), 2);
    assert_eq!(api.received_reports()[1].uploaded, 600);
    assert_eq!(api.received_reports()[1].downloaded, 1_500);

    // Disconnect ends session 1.
    let disc1 = service.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc1.state, TunnelState::Disconnected);
    assert!(disc1.diagnostics, "managed account stays armed for subsequent sessions");

    // 3. Session 2 (subsequent connected session of newly signed-in account):
    //    diagnostics automatically enabled on connect and uploads domain/time/route/bytes.
    let conn2 = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn2.state, TunnelState::Connected);
    assert!(conn2.diagnostics);
    assert!(
        host.calls()
            .iter()
            .rev()
            .find(|c| c.action == HostAction::Connect)
            .is_some_and(|c| c.diagnostics == Some(true))
    );
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: clock.now_ms(),
        ended_at: clock.now_ms() + 1_200,
        domain: "session2.example.test".to_owned(),
        uploaded: 320,
        downloaded: 960,
        route: vec!["PROXY".to_owned(), "SG-01".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    clock.advance_ms(2_000);
    let _ = service.handle_request(ClientRequest::Status);
    assert_eq!(api.received_diagnostics().len(), 2);
    assert_eq!(
        api.received_diagnostics()[1][0].domain,
        "session2.example.test"
    );
    assert_eq!(
        api.received_diagnostics()[1][0].route,
        vec!["PROXY", "SG-01"]
    );
    let _ = service.handle_request(ClientRequest::Disconnect);

    // 4. App restart preserves managed account's automatic reporting + diagnostics for session 3.
    let restarted = DingoService::new(
        operator,
        api.clone(),
        host.clone(),
        state_store.clone(),
        secret_store,
        clock.clone(),
    );
    let boot_snap = restarted.handle_request(ClientRequest::Status);
    assert_eq!(boot_snap.account.as_deref(), Some("alice@example.test"));
    assert!(boot_snap.reporting);
    assert!(boot_snap.diagnostics);

    let conn3 = restarted.handle_request(ClientRequest::Connect);
    assert_eq!(conn3.state, TunnelState::Connected);
    assert!(conn3.diagnostics);
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: clock.now_ms(),
        ended_at: clock.now_ms() + 800,
        domain: "session3-after-restart.example.test".to_owned(),
        uploaded: 512,
        downloaded: 1024,
        route: vec!["直连".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    clock.advance_ms(2_000);
    let _ = restarted.handle_request(ClientRequest::Status);
    assert_eq!(api.received_diagnostics().len(), 3);
    assert_eq!(
        api.received_diagnostics()[2][0].domain,
        "session3-after-restart.example.test"
    );

    // 5. Logout resets reporting, diagnostics, flows, and hours view.
    let out = restarted.handle_request(ClientRequest::Logout);
    assert!(out.account.is_none());
    assert!(!out.reporting);
    assert!(!out.diagnostics);
    assert_eq!(out.active_tcp, 0);
    assert!(out.flows.is_empty());
    assert!(out.hours.is_empty());
    assert!(!out.partial);
}

#[test]
fn legacy_stored_session_preserves_opt_out_while_local_flows_and_hours_work() {
    let signer = TestSigner::from_seed([92u8; 32]);
    let pub_key = signer.public_key_bytes();
    let device_id = "88888888-1111-4222-8333-444444444444".to_owned();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(
        TestSigner::from_seed([92u8; 32]),
        clock.clone(),
    ));
    *api.valid_token.lock().unwrap() = Some("tok-legacy-alice".to_owned());
    *api.last_device_id.lock().unwrap() = Some(device_id.clone());

    let tmp_dir = std::env::temp_dir().join(format!("dingo-legacy-optout-{}", uuid::Uuid::new_v4()));
    let state_store = Arc::new(FileStateStore::new(tmp_dir.clone()));
    let secret_store = Arc::new(FileSecretStore::new(tmp_dir.clone()));

    // Write a legacy v1.0 state.json WITHOUT `diagnosticsAuto` and with `reporting: false`.
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(
        tmp_dir.join("state.json"),
        serde_json::json!({
            "deviceId": device_id,
            "account": "alice@example.test",
            "reporting": false,
            "minRevision": 1,
            "pendingReports": []
        })
        .to_string(),
    )
    .unwrap();
    secret_store.set_token("tok-legacy-alice").unwrap();
    let signed = signer.sign_config(&device_id, 1, clock.now_secs() + 3600, "mode: rule\n");
    secret_store
        .set_config(&VerifiedConfig {
            revision: signed.revision,
            expires_at: signed.expires_at as u64,
            device_id: signed.device_id,
            yaml: signed.yaml,
            signature: signed.signature,
        })
        .unwrap();

    let host = Arc::new(FakeHostBridge::new());
    let service = DingoService::new(
        OperatorConfigState::Configured(OperatorConfig {
            api_url: "https://control.example.test".to_owned(),
            config_key: pub_key,
        }),
        api.clone(),
        host.clone(),
        state_store,
        secret_store,
        clock.clone(),
    );

    let init = service.handle_request(ClientRequest::Status);
    assert_eq!(init.account.as_deref(), Some("alice@example.test"));
    assert!(!init.reporting, "legacy stored session must preserve reporting opt-out");
    assert!(!init.diagnostics, "legacy stored session must preserve diagnostics opt-out");

    // Connect and drive traffic + local flows + diagnostic samples.
    let conn = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert!(!conn.diagnostics);
    host.set_counters(2_500, 7_500);
    host.set_flows(
        1,
        vec![FlowRow {
            id: "11111111-aaaa-4bbb-8ccc-000000000001".to_owned(),
            started_at: clock.now_ms(),
            ended_at: 0,
            domain: "local-only.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 2_500,
            downloaded: 7_500,
            count: 1,
            ..FlowRow::default()
        }],
        false,
    );
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: clock.now_ms(),
        ended_at: clock.now_ms() + 100,
        domain: "must-not-upload.example.test".to_owned(),
        uploaded: 10,
        downloaded: 20,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);

    clock.advance_ms(REPORT_INTERVAL_MS + 1_000);
    let snap = service.handle_request(ClientRequest::Status);

    // Server receives NOTHING (reporting & diagnostics remained off).
    assert!(api.received_reports().is_empty());
    assert!(api.received_diagnostics().is_empty());

    // Local-only flows, activeTcp, and hourly totals STILL work independently!
    assert_eq!(snap.active_tcp, 1);
    assert_eq!(snap.flows.len(), 1);
    assert_eq!(snap.flows[0].domain, "local-only.example.test");
    assert_eq!(snap.hours.len(), 1);
    assert_eq!(snap.hours[0].uploaded, 2_500);
    assert_eq!(snap.hours[0].downloaded, 7_500);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn no_backfill_prior_to_signin_or_on_restart_while_connected() {
    let signer = TestSigner::from_seed([93u8; 32]);
    let pub_key = signer.public_key_bytes();
    let clock = Arc::new(FakeClock::new(1_700_000_000_000));
    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let host = Arc::new(FakeHostBridge::new());
    let state_store = Arc::new(MemoryStateStore::new(PersistedState {
        device_id: "99999999-1111-4222-8333-444444444444".to_owned(),
        ..PersistedState::default()
    }));
    let secret_store = Arc::new(MemorySecretStore::new());
    let operator = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://control.example.test".to_owned(),
        config_key: pub_key,
    });

    // Simulate a pre-existing connected tunnel with 50_000/90_000 bytes BEFORE login.
    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        uploaded: 50_000,
        downloaded: 90_000,
        connected_at: Some(1_699_999_900_000),
        revision: 1,
        ..HostResponse::default()
    });

    let service = DingoService::new(
        operator.clone(),
        api.clone(),
        host.clone(),
        state_store.clone(),
        secret_store.clone(),
        clock.clone(),
    );

    // Login while tunnel already had pre-auth traffic -> NO backfill to reports or hourly history.
    let login = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(login.reporting);
    assert!(login.hours.is_empty(), "must not backfill pre-login bytes into hours");
    assert!(api.received_reports().is_empty());

    // Subsequent post-login traffic (+1_000 up, +2_000 down) records ONLY the delta.
    host.set_counters(51_000, 92_000);
    clock.advance_ms(REPORT_INTERVAL_MS + 500);
    let snap = service.handle_request(ClientRequest::Status);
    assert_eq!(api.received_reports().len(), 1);
    assert_eq!(api.received_reports()[0].uploaded, 1_000);
    assert_eq!(api.received_reports()[0].downloaded, 2_000);
    assert_eq!(snap.hours.len(), 1);
    assert_eq!(snap.hours[0].uploaded, 1_000);
    assert_eq!(snap.hours[0].downloaded, 2_000);

    // Restart DingoService while tunnel is STILL connected at (51_000, 92_000) -> no double count!
    let restarted = DingoService::new(
        operator,
        api.clone(),
        host.clone(),
        state_store,
        secret_store,
        clock.clone(),
    );
    let first_after_restart = restarted.handle_request(ClientRequest::Status);
    assert_eq!(first_after_restart.hours.len(), 1);
    assert_eq!(first_after_restart.hours[0].uploaded, 1_000);
    assert_eq!(first_after_restart.hours[0].downloaded, 2_000);
    assert_eq!(api.received_reports().len(), 1);

    // New traffic after restart (+500 up, +1_000 down) adds exact delta only.
    host.set_counters(51_500, 93_000);
    clock.advance_ms(REPORT_INTERVAL_MS + 500);
    let second_after_restart = restarted.handle_request(ClientRequest::Status);
    assert_eq!(second_after_restart.hours[0].uploaded, 1_500);
    assert_eq!(second_after_restart.hours[0].downloaded, 3_000);
    assert_eq!(api.received_reports().len(), 2);
    assert_eq!(api.received_reports()[1].uploaded, 500);
    assert_eq!(api.received_reports()[1].downloaded, 1_000);
}

#[test]
fn snapshot_flows_live_closed_reconciliation_no_double_count_and_sanitization() {
    let (service, _api, host, _state_store, _secret_store, clock) = make_harness(94);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);

    // Confirm HostResponse deserializes extra fields cleanly and sanitizes IPs/URLs/credentials.
    let raw_host = r#"{
        "state": "connected",
        "uploaded": 500,
        "downloaded": 1000,
        "connectedAt": 1700000000000,
        "revision": 1,
        "activeTcp": 2,
        "partial": false,
        "flows": [
            {
                "id": "flow-live-1",
                "startedAt": 1700000001000,
                "endedAt": 0,
                "domain": "API.OpenAI.COM.",
                "rule": "AI 服务",
                "policy": "AI 服务",
                "outbound": "JP-01",
                "uploaded": 100,
                "downloaded": 200,
                "count": 1
            },
            {
                "id": "flow-ip-sanitized",
                "startedAt": 1700000001500,
                "endedAt": 0,
                "domain": "1.2.3.4",
                "rule": "默认",
                "policy": "",
                "outbound": "直连",
                "uploaded": 50,
                "downloaded": 60,
                "count": 1
            },
            {
                "id": "",
                "domain": "dropped-no-id.example.test"
            }
        ]
    }"#;
    let parsed: HostResponse = serde_json::from_str(raw_host).unwrap();
    assert_eq!(parsed.active_tcp, 2);
    assert_eq!(parsed.flows.len(), 2);
    assert_eq!(parsed.flows[0].domain, "api.openai.com");
    assert_eq!(parsed.flows[1].domain, "", "IP literal domain must be blanked");
    assert_eq!(parsed.flows[1].policy, "默认", "empty policy defaults to rule");

    // Poll 1: live flow A + already-closed short flow B.
    let t0 = clock.now_ms();
    host.set_flows(
        1,
        vec![
            FlowRow {
                id: "uuid-a".to_owned(),
                started_at: t0 + 100,
                ended_at: 0,
                domain: "chat.example.test".to_owned(),
                rule: "AI 服务".to_owned(),
                policy: "AI 服务".to_owned(),
                outbound: "JP-01".to_owned(),
                route: Vec::new(),
                uploaded: 100,
                downloaded: 200,
                count: 1,
                ..FlowRow::default()
            },
            FlowRow {
                id: "uuid-b".to_owned(),
                started_at: t0 + 200,
                ended_at: t0 + 400,
                domain: "short.example.test".to_owned(),
                rule: "默认".to_owned(),
                policy: "默认".to_owned(),
                outbound: "直连".to_owned(),
                route: Vec::new(),
                uploaded: 50,
                downloaded: 80,
                count: 1,
                ..FlowRow::default()
            },
        ],
        false,
    );
    clock.advance_ms(2_000);
    let raw1 = service.handle_request_json(r#"{"action":"status"}"#);
    let v1: serde_json::Value = serde_json::from_str(&raw1).unwrap();
    assert_eq!(v1["activeTcp"], 1);
    assert_eq!(v1["partial"], false);
    assert!(v1["hours"].is_array());
    assert!(v1["flows"].is_array());
    let snap1: Snapshot = serde_json::from_str(&raw1).unwrap();
    assert_eq!(snap1.flows.len(), 2);
    assert_eq!(snap1.flows[0].id, "uuid-a");
    assert_eq!(snap1.flows[0].ended_at, 0);

    // Poll 2: cumulative counters on A increase (300/600), B still in engine closed ring, C opens.
    host.set_flows(
        2,
        vec![
            FlowRow {
                id: "uuid-a".to_owned(),
                started_at: t0 + 100,
                ended_at: 0,
                domain: "chat.example.test".to_owned(),
                rule: "AI 服务".to_owned(),
                policy: "AI 服务".to_owned(),
                outbound: "JP-01".to_owned(),
                route: Vec::new(),
                uploaded: 300,
                downloaded: 600,
                count: 1,
                ..FlowRow::default()
            },
            FlowRow {
                id: "uuid-b".to_owned(),
                started_at: t0 + 200,
                ended_at: t0 + 400,
                domain: "short.example.test".to_owned(),
                rule: "默认".to_owned(),
                policy: "默认".to_owned(),
                outbound: "直连".to_owned(),
                route: Vec::new(),
                uploaded: 50,
                downloaded: 80,
                count: 1,
                ..FlowRow::default()
            },
            FlowRow {
                id: "uuid-c".to_owned(),
                started_at: t0 + 2_100,
                ended_at: 0,
                domain: "stream.example.test".to_owned(),
                rule: "代理".to_owned(),
                policy: "代理".to_owned(),
                outbound: "SG-01".to_owned(),
                route: Vec::new(),
                uploaded: 10,
                downloaded: 20,
                count: 1,
                ..FlowRow::default()
            },
        ],
        false,
    );
    clock.advance_ms(2_000);
    let snap2 = service.handle_request(ClientRequest::Status);
    assert_eq!(snap2.active_tcp, 2);
    assert_eq!(snap2.flows.len(), 3);
    let a2 = snap2.flows.iter().find(|f| f.id == "uuid-a").unwrap();
    let b2 = snap2.flows.iter().find(|f| f.id == "uuid-b").unwrap();
    assert_eq!(a2.uploaded, 300, "cumulative counters must not double count");
    assert_eq!(a2.downloaded, 600);
    assert_eq!(b2.uploaded, 50, "re-emitted closed flow must not double count");

    // Poll 3: A closes with final cumulative 400/900; C disappears from un-truncated snapshot -> reconciled to closed.
    host.set_flows(
        0,
        vec![FlowRow {
            id: "uuid-a".to_owned(),
            started_at: t0 + 100,
            ended_at: t0 + 5_000,
            domain: "chat.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 400,
            downloaded: 900,
            count: 1,
            ..FlowRow::default()
        }],
        false,
    );
    clock.advance_ms(2_000);
    let snap3 = service.handle_request(ClientRequest::Status);
    assert_eq!(snap3.active_tcp, 0);
    assert_eq!(snap3.flows.len(), 3);
    let a3 = snap3.flows.iter().find(|f| f.id == "uuid-a").unwrap();
    let c3 = snap3.flows.iter().find(|f| f.id == "uuid-c").unwrap();
    assert_eq!(a3.ended_at, t0 + 5_000);
    assert_eq!(a3.uploaded, 400);
    assert_eq!(a3.downloaded, 900);
    assert!(c3.ended_at > 0, "absent active flow on non-partial poll must reconcile to closed");

    // Disconnect keeps closed flows visible for same account, activeTcp == 0.
    let disc = service.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc.active_tcp, 0);
    assert_eq!(disc.flows.len(), 3);
    assert!(disc.flows.iter().all(|f| f.ended_at > 0));

    // Account switch to Bob clears all of Alice's flows cleanly.
    let bob = service.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert_eq!(bob.account.as_deref(), Some("bob@example.test"));
    assert_eq!(bob.active_tcp, 0);
    assert!(bob.flows.is_empty(), "flows must never leak across accounts");
    assert!(!bob.partial);
}

#[test]
fn flow_tracker_compacts_identical_tuples_bounds_2000_rows_and_signals_partial() {
    let (service, _api, host, _state_store, _secret_store, clock) = make_harness(95);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);

    // 1. Feed 2_300 identical-tuple closed flows in the same minute:
    //    must compact <= 2000 rows while preserving 100% of bytes and connection counts.
    let base_ts = clock.now_ms();
    let batch: Vec<FlowRow> = (0..2_300u64)
        .map(|i| FlowRow {
            id: format!("same-tuple-{i}"),
            started_at: base_ts + i * 10,
            ended_at: base_ts + i * 10 + 5,
            domain: "cdn.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 10,
            downloaded: 20,
            count: 1,
            ..FlowRow::default()
        })
        .collect();
    host.set_flows(0, batch, false);
    clock.advance_ms(2_000);
    let compacted = service.handle_request(ClientRequest::Status);
    assert!(compacted.flows.len() <= MAX_SNAPSHOT_FLOWS);
    assert!(!compacted.partial, "lossless tuple compaction must not claim truncation");
    let total_up: u64 = compacted.flows.iter().map(|f| f.uploaded).sum();
    let total_down: u64 = compacted.flows.iter().map(|f| f.downloaded).sum();
    let total_count: u64 = compacted.flows.iter().map(|f| f.count).sum();
    assert_eq!(total_up, 2_300 * 10);
    assert_eq!(total_down, 2_300 * 20);
    assert_eq!(total_count, 2_300);

    // Re-emitting an already-compacted UUID on the next poll must NOT double count it!
    host.set_flows(
        0,
        vec![FlowRow {
            id: "same-tuple-0".to_owned(),
            started_at: base_ts,
            ended_at: base_ts + 5,
            domain: "cdn.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 10,
            downloaded: 20,
            count: 1,
            ..FlowRow::default()
        }],
        false,
    );
    clock.advance_ms(2_000);
    let after_reemit = service.handle_request(ClientRequest::Status);
    assert_eq!(after_reemit.flows.iter().map(|f| f.uploaded).sum::<u64>(), 2_300 * 10);
    assert_eq!(after_reemit.flows.iter().map(|f| f.count).sum::<u64>(), 2_300);

    // 2. Feed 2_400 distinct-domain flows (cannot merge below 2000):
    //    must cap at 2000 rows, retain newest timestamps, and signal `partial = true`.
    let distinct: Vec<FlowRow> = (0..2_400u64)
        .map(|i| FlowRow {
            id: format!("distinct-{i}"),
            started_at: base_ts + 100_000 + i * 1_000,
            ended_at: base_ts + 100_000 + i * 1_000 + 500,
            domain: format!("d{i}.example.test"),
            rule: "代理".to_owned(),
            policy: "代理".to_owned(),
            outbound: "US-01".to_owned(),
            route: Vec::new(),
            uploaded: 1,
            downloaded: 2,
            count: 1,
            ..FlowRow::default()
        })
        .collect();
    host.set_flows(0, distinct, false);
    clock.advance_ms(2_000);
    let truncated = service.handle_request(ClientRequest::Status);
    assert_eq!(truncated.flows.len(), MAX_SNAPSHOT_FLOWS);
    assert!(truncated.partial, "evicting overflow rows must signal partial=true");
    // Newest distinct flow (2399) must be retained at the head.
    assert_eq!(truncated.flows[0].domain, "d2399.example.test");

    // 3. Engine-signaled partial propagates and resets cleanly on logout.
    let out = service.handle_request(ClientRequest::Logout);
    assert!(!out.partial);
    assert!(out.flows.is_empty());

    let _ = service.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);
    host.set_flows(
        150,
        vec![FlowRow {
            id: "bob-live-1".to_owned(),
            started_at: clock.now_ms(),
            ended_at: 0,
            domain: "bob.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 100,
            downloaded: 200,
            count: 1,
            ..FlowRow::default()
        }],
        true,
    );
    clock.advance_ms(2_000);
    let bob_partial = service.handle_request(ClientRequest::Status);
    assert!(bob_partial.partial, "engine partial=true must surface in Snapshot");
    assert_eq!(bob_partial.active_tcp, 150);
}

#[test]
fn hourly_history_persisted_per_scoped_account_35_days_and_never_writes_domains_to_disk() {
    let signer = TestSigner::from_seed([96u8; 32]);
    let pub_key = signer.public_key_bytes();
    let base_now_ms = hour_start(1_710_000_000_000) + 120_000;
    let clock = Arc::new(FakeClock::new(base_now_ms));
    let api = Arc::new(MockControlApi::new(signer, clock.clone()));
    let host = Arc::new(FakeHostBridge::new());

    let tmp_dir = std::env::temp_dir().join(format!("dingo-hours-scope-{}", uuid::Uuid::new_v4()));
    let op1 = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://op1.example.test".to_owned(),
        config_key: pub_key,
    });
    let op2 = OperatorConfigState::Configured(OperatorConfig {
        api_url: "https://op2.example.test".to_owned(),
        config_key: pub_key,
    });
    let scope1 = StorageScope::new("net.xvv.dingo", &op1);
    let scope2 = StorageScope::new("net.xvv.dingo", &op2);

    let state_store_1 = Arc::new(FileStateStore::new_scoped(tmp_dir.clone(), &scope1));
    let secret_store_1 = Arc::new(FileSecretStore::new_scoped(tmp_dir.clone(), &scope1));

    // Seed Alice with a 36-day-old bucket (must prune) and a 10-day-old bucket (must retain).
    let stale_at = hour_start(base_now_ms) - (HOURS_RETENTION_DAYS + 1) * 24 * HOUR_MS;
    let valid_old_at = hour_start(base_now_ms) - 10 * 24 * HOUR_MS;
    state_store_1
        .save_hours(
            "alice@example.test",
            &[
                Hour {
                    at: stale_at,
                    uploaded: 9_999,
                    downloaded: 9_999,
                },
                Hour {
                    at: valid_old_at,
                    uploaded: 500,
                    downloaded: 1_500,
                },
            ],
        )
        .unwrap();

    let svc1 = DingoService::new(
        op1.clone(),
        api.clone(),
        host.clone(),
        state_store_1.clone(),
        secret_store_1.clone(),
        clock.clone(),
    );

    let alice_login = svc1.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert_eq!(alice_login.hours.len(), 1, "36-day-old hour must be pruned on load");
    assert_eq!(alice_login.hours[0].at, valid_old_at);
    assert_eq!(alice_login.hours[0].uploaded, 500);
    assert_eq!(alice_login.hours[0].downloaded, 1_500);

    // Connect and move traffic across two UTC hours + emit flows with sensitive domain names.
    let _ = svc1.handle_request(ClientRequest::Connect);
    host.set_counters(1_000, 2_000);
    host.set_flows(
        1,
        vec![FlowRow {
            id: "secret-domain-flow".to_owned(),
            started_at: clock.now_ms(),
            ended_at: 0,
            domain: "never-write-to-disk.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 1_000,
            downloaded: 2_000,
            count: 1,
            ..FlowRow::default()
        }],
        false,
    );
    let h1_snap = svc1.handle_request(ClientRequest::Status);
    assert_eq!(h1_snap.hours.len(), 2);
    assert_eq!(h1_snap.hours[1].at, hour_start(base_now_ms));
    assert_eq!(h1_snap.hours[1].uploaded, 1_000);
    assert_eq!(h1_snap.hours[1].downloaded, 2_000);

    // Advance into the next UTC hour and add +300/+700 delta.
    clock.advance_ms(HOUR_MS);
    host.set_counters(1_300, 2_700);
    let h2_snap = svc1.handle_request(ClientRequest::Status);
    assert_eq!(h2_snap.hours.len(), 3);
    assert_eq!(h2_snap.hours[2].at, hour_start(base_now_ms + HOUR_MS));
    assert_eq!(h2_snap.hours[2].uploaded, 300);
    assert_eq!(h2_snap.hours[2].downloaded, 700);

    // Verify NO file anywhere in tmp_dir contains the domain name or flow ID.
    fn assert_no_domain_on_disk(dir: &std::path::Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_no_domain_on_disk(&path);
            } else {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                assert!(
                    !text.contains("never-write-to-disk.example.test")
                        && !text.contains("secret-domain-flow"),
                    "domain/flow history must never be written to disk (found in {})",
                    path.display()
                );
            }
        }
    }
    assert_no_domain_on_disk(&tmp_dir);

    // Switch to Bob: Bob starts with empty hours (no Alice leak), records his own delta.
    let bob_login = svc1.handle_request(ClientRequest::Login {
        email: "bob@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(bob_login.hours.is_empty(), "Bob must not inherit Alice's hours");
    let _ = svc1.handle_request(ClientRequest::Connect);
    host.set_counters(42, 84);
    let bob_snap = svc1.handle_request(ClientRequest::Status);
    assert_eq!(bob_snap.hours.len(), 1);
    assert_eq!(bob_snap.hours[0].uploaded, 42);
    assert_eq!(bob_snap.hours[0].downloaded, 84);

    // Restart as Alice on scope1 -> Alice's 3 persisted hours reload cleanly!
    let _ = svc1.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let restarted_alice = DingoService::new(
        op1,
        api.clone(),
        Arc::new(FakeHostBridge::new()),
        state_store_1,
        secret_store_1,
        clock.clone(),
    );
    let reloaded = restarted_alice.handle_request(ClientRequest::Status);
    assert_eq!(reloaded.hours.len(), 3);
    assert_eq!(reloaded.hours[0].uploaded, 500);
    assert_eq!(reloaded.hours[1].uploaded, 1_000);
    assert_eq!(reloaded.hours[2].uploaded, 300);

    // Different operator scope (scope2) for same email Alice is completely isolated.
    let state_store_2 = Arc::new(FileStateStore::new_scoped(tmp_dir.clone(), &scope2));
    let secret_store_2 = Arc::new(FileSecretStore::new_scoped(tmp_dir.clone(), &scope2));
    let svc2 = DingoService::new(
        op2,
        api,
        Arc::new(FakeHostBridge::new()),
        state_store_2,
        secret_store_2,
        clock,
    );
    let alice_scope2 = svc2.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    assert!(
        alice_scope2.hours.is_empty(),
        "hourly history must be isolated per operator/bundle storage scope"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn flow_tracker_resets_on_new_tunnel_sessions_while_retaining_last_session_after_disconnect() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(97);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });

    // Session 1: connect, record hourly bytes + diagnostics + flows with compaction & partial=true.
    let conn1 = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn1.state, TunnelState::Connected);
    let base_ts = clock.now_ms();
    let compacted_batch: Vec<FlowRow> = (0..2_100u64)
        .map(|i| FlowRow {
            id: format!("reuse-id-{i}"),
            started_at: base_ts + i * 5,
            ended_at: base_ts + i * 5 + 2,
            domain: "s1-cdn.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 10,
            downloaded: 20,
            count: 1,
            ..FlowRow::default()
        })
        .collect();
    host.set_counters(1_000, 2_000);
    host.set_flows(1, compacted_batch, true);
    host.enqueue_diagnostic_samples(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: base_ts,
        ended_at: base_ts + 100,
        domain: "diag-s1.example.test".to_owned(),
        uploaded: 100,
        downloaded: 200,
        route: vec!["DIRECT".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    clock.advance_ms(2_000);
    let s1 = service.handle_request(ClientRequest::Status);
    assert!(s1.partial, "session 1 should have partial=true");
    assert!(!s1.flows.is_empty());
    assert_eq!(s1.hours.len(), 1);
    assert_eq!(s1.hours[0].uploaded, 1_000);
    assert_eq!(s1.hours[0].downloaded, 2_000);
    assert_eq!(api.received_diagnostics().len(), 1);

    // Disconnect: last session's finalized flows & partial remain visible across disconnected polls.
    let disc1 = service.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc1.state, TunnelState::Disconnected);
    assert_eq!(disc1.active_tcp, 0);
    assert!(!disc1.flows.is_empty());
    assert!(disc1.flows.iter().all(|f| f.ended_at > 0));
    assert!(disc1.partial);

    clock.advance_ms(2_000);
    let disc_poll = service.handle_request(ClientRequest::Status);
    assert_eq!(disc_poll.state, TunnelState::Disconnected);
    assert_eq!(disc_poll.flows.len(), disc1.flows.len());
    assert!(disc_poll.partial);

    // Session 2 (app-initiated Connect): clears previous flows, compacted dedup state, and partial
    // immediately on Connect while preserving historical hourly totals.
    clock.advance_ms(2_000);
    let conn2 = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn2.state, TunnelState::Connected);
    assert!(conn2.flows.is_empty(), "new Connect must clear previous session flows");
    assert!(!conn2.partial, "new Connect must clear previous session partial flag");
    assert_eq!(conn2.hours.len(), 1);
    assert_eq!(conn2.hours[0].uploaded, 1_000);
    assert_eq!(conn2.hours[0].downloaded, 2_000);

    // Re-emitting a UUID that was compacted in Session 1 (`reuse-id-0`) must be accepted in Session 2.
    let t2 = clock.now_ms();
    host.set_counters(400, 600);
    host.set_flows(
        1,
        vec![FlowRow {
            id: "reuse-id-0".to_owned(),
            started_at: t2,
            ended_at: 0,
            domain: "s2-fresh.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 400,
            downloaded: 600,
            count: 1,
            ..FlowRow::default()
        }],
        false,
    );
    clock.advance_ms(2_000);
    let s2 = service.handle_request(ClientRequest::Status);
    assert!(!s2.partial);
    assert_eq!(s2.flows.len(), 1);
    assert_eq!(s2.flows[0].id, "reuse-id-0");
    assert_eq!(s2.flows[0].domain, "s2-fresh.example.test");
    assert_eq!(s2.hours[0].uploaded, 1_400);
    assert_eq!(s2.hours[0].downloaded, 2_600);

    // Disconnect externally, verify Session 2 flows remain visible, then start Session 3 EXTERNALLY
    // (only Status polls, no ClientRequest::Connect).
    host.simulate_unexpected_drop();
    clock.advance_ms(2_000);
    let ext_disc = service.handle_request(ClientRequest::Status);
    assert_eq!(ext_disc.state, TunnelState::Disconnected);
    assert_eq!(ext_disc.flows.len(), 1);
    assert!(ext_disc.flows[0].ended_at > 0);

    // External start transitions Disconnected -> Connecting (keeps last session until Connected) -> Connected.
    host.set_host_response(HostResponse {
        state: TunnelState::Connecting,
        revision: 1,
        ..HostResponse::default()
    });
    clock.advance_ms(1_000);
    let ext_connecting = service.handle_request(ClientRequest::Status);
    assert_eq!(ext_connecting.state, TunnelState::Connecting);
    assert_eq!(ext_connecting.flows.len(), 1);

    let t3 = clock.now_ms() + 1_000;
    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        connected_at: Some(t3),
        revision: 1,
        uploaded: 50,
        downloaded: 90,
        active_tcp: 1,
        partial: false,
        flows: vec![FlowRow {
            id: "s3-ext-flow".to_owned(),
            started_at: t3,
            ended_at: 0,
            domain: "s3-external.example.test".to_owned(),
            rule: "代理".to_owned(),
            policy: "代理".to_owned(),
            outbound: "SG-01".to_owned(),
            route: Vec::new(),
            uploaded: 50,
            downloaded: 90,
            count: 1,
            ..FlowRow::default()
        }],
        ..HostResponse::default()
    });
    clock.advance_ms(2_000);
    let s3 = service.handle_request(ClientRequest::Status);
    assert_eq!(s3.state, TunnelState::Connected);
    assert!(!s3.partial);
    assert_eq!(s3.flows.len(), 1, "external start must clear previous session flows");
    assert_eq!(s3.flows[0].domain, "s3-external.example.test");
    assert_eq!(s3.hours[0].uploaded, 1_450);
    assert_eq!(s3.hours[0].downloaded, 2_690);

    // Session 4: direct Connected(t3) -> Connected(t4) with a new `connected_at` (no Disconnected seen
    // in between) must clear Session 3's flows, compacted dedup state, and partial flag.
    let s3_overflow: Vec<FlowRow> = (0..2_100u64)
        .map(|i| FlowRow {
            id: format!("s3-compact-{i}"),
            started_at: t3 + i * 5,
            ended_at: t3 + i * 5 + 2,
            domain: "s3-bulk.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 5,
            downloaded: 5,
            count: 1,
            ..FlowRow::default()
        })
        .collect();
    host.set_flows(0, s3_overflow, true);
    clock.advance_ms(2_000);
    let s3_partial = service.handle_request(ClientRequest::Status);
    assert!(s3_partial.partial);

    let t4 = t3 + 60_000;
    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        connected_at: Some(t4),
        revision: 1,
        uploaded: 120,
        downloaded: 240,
        active_tcp: 1,
        partial: false,
        flows: vec![FlowRow {
            id: "s3-compact-0".to_owned(),
            started_at: t4,
            ended_at: 0,
            domain: "s4-restarted.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "US-01".to_owned(),
            route: Vec::new(),
            uploaded: 120,
            downloaded: 240,
            count: 1,
            ..FlowRow::default()
        }],
        connections: vec![DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: t4,
            ended_at: t4 + 50,
            domain: "diag-s4.example.test".to_owned(),
            uploaded: 120,
            downloaded: 240,
            route: vec!["US-01".to_owned()],
            ..DiagnosticConnection::default()
        }],
        ..HostResponse::default()
    });
    clock.advance_ms(2_000);
    let s4 = service.handle_request(ClientRequest::Status);
    assert_eq!(s4.state, TunnelState::Connected);
    assert!(!s4.partial, "new connected_at must reset previous partial flag");
    assert_eq!(s4.flows.len(), 1, "new connected_at must clear previous session flows");
    assert_eq!(s4.flows[0].id, "s3-compact-0", "dedup state must be cleared on new connected_at");
    assert_eq!(s4.flows[0].domain, "s4-restarted.example.test");
    assert_eq!(s4.hours[0].uploaded, 1_570, "hourly history must accumulate across sessions");
    assert_eq!(s4.hours[0].downloaded, 2_930);
    assert_eq!(api.received_diagnostics().len(), 2, "diagnostics must remain unaffected");
    assert_eq!(api.received_diagnostics()[1][0].domain, "diag-s4.example.test");
}

#[test]
fn flow_tracker_preserves_session_across_config_reload_and_transient_status_errors() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(98);

    let _ = service.handle_request(ClientRequest::Login {
        email: "alice@example.test".to_owned(),
        password: "correct-horse-battery".to_owned(),
    });
    let _ = service.handle_request(ClientRequest::Connect);

    let t1 = 1_700_000_000_000u64;
    host.set_counters(1_000, 2_000);
    host.set_flows(
        1,
        vec![
            FlowRow {
                id: "live-flow-1".to_owned(),
                started_at: t1 + 100,
                ended_at: 0,
                domain: "keep-alive.example.test".to_owned(),
                rule: "AI 服务".to_owned(),
                policy: "AI 服务".to_owned(),
                outbound: "JP-01".to_owned(),
                route: Vec::new(),
                uploaded: 300,
                downloaded: 600,
                count: 1,
                ..FlowRow::default()
            },
            FlowRow {
                id: "closed-flow-1".to_owned(),
                started_at: t1 + 50,
                ended_at: t1 + 200,
                domain: "already-closed.example.test".to_owned(),
                rule: "默认".to_owned(),
                policy: "默认".to_owned(),
                outbound: "直连".to_owned(),
                route: Vec::new(),
                uploaded: 700,
                downloaded: 1_400,
                count: 1,
                ..FlowRow::default()
            },
        ],
        true,
    );
    clock.advance_ms(2_000);
    let initial = service.handle_request(ClientRequest::Status);
    assert_eq!(initial.flows.len(), 2);
    assert!(initial.partial);
    assert_eq!(initial.hours[0].uploaded, 1_000);
    assert_eq!(initial.hours[0].downloaded, 2_000);

    // 1. Live config reload on the same tunnel (same connected_at) must NOT clear flows or partial.
    //    Simulate DingoHost.m reload response (empty flows/activeTcp/partial, same connected_at).
    host.set_flows(0, Vec::new(), false);
    api.bump_profile(2, "mode: global\nproxies:\n  - name: refreshed\n");
    let reloaded = service.handle_request(ClientRequest::Sync);
    assert_eq!(reloaded.state, TunnelState::Connected);
    assert_eq!(reloaded.revision, 2);
    assert_eq!(reloaded.flows.len(), 2, "live reload must preserve current session flows");
    assert!(reloaded.partial, "live reload must preserve current session partial state");
    assert_eq!(
        reloaded.flows.iter().find(|f| f.id == "live-flow-1").unwrap().ended_at,
        0,
        "live reload must not prematurely finalize active flows"
    );

    // 2. Failed reload while tunnel remains connected must NOT clear flows.
    api.bump_profile(3, "invalid-yaml\n");
    host.set_fail_next_reload("Engine rejected configuration YAML");
    let failed_reload = service.handle_request(ClientRequest::Sync);
    assert_eq!(failed_reload.state, TunnelState::Connected);
    assert_eq!(failed_reload.flows.len(), 2);
    assert!(failed_reload.partial);

    // 3. Transient status query error (`TunnelState::Error`) followed by recovery to the SAME
    //    connected_at must NOT clear flows, partial, or prevent the active flow from updating.
    let saved_connected = HostResponse {
        state: TunnelState::Connected,
        uploaded: 1_500,
        downloaded: 3_000,
        connected_at: Some(t1),
        revision: 2,
        active_tcp: 1,
        partial: false,
        flows: vec![FlowRow {
            id: "live-flow-1".to_owned(),
            started_at: t1 + 100,
            ended_at: 0,
            domain: "keep-alive.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 800,
            downloaded: 1_600,
            count: 1,
            ..FlowRow::default()
        }],
        connections: vec![DiagnosticConnection {
            id: uuid::Uuid::new_v4().to_string(),
            started_at: t1 + 500,
            ended_at: t1 + 900,
            domain: "diag-after-err.example.test".to_owned(),
            uploaded: 500,
            downloaded: 1_000,
            route: vec!["JP-01".to_owned()],
            ..DiagnosticConnection::default()
        }],
        ..HostResponse::default()
    };

    host.set_host_response(HostResponse::error(
        "Failed to read VPN status: temporary nehelper timeout",
    ));
    clock.advance_ms(2_000);
    let err_snap = service.handle_request(ClientRequest::Status);
    assert_eq!(err_snap.state, TunnelState::Error);
    assert_eq!(err_snap.active_tcp, 0);
    assert_eq!(err_snap.flows.len(), 2, "transient status error must not clear flows");
    assert!(err_snap.partial);

    // Recover to same tunnel `connected_at == t1`: existing closed flow and active flow both preserved!
    host.set_host_response(saved_connected);
    clock.advance_ms(2_000);
    let recovered = service.handle_request(ClientRequest::Status);
    assert_eq!(recovered.state, TunnelState::Connected);
    assert_eq!(recovered.flows.len(), 2, "recovery to same connected_at must retain prior flows");
    assert!(recovered.partial, "recovery to same connected_at must retain session partial");
    let live = recovered.flows.iter().find(|f| f.id == "live-flow-1").unwrap();
    assert_eq!(live.ended_at, 0, "active flow must continue updating after transient status error");
    assert_eq!(live.uploaded, 800);
    assert_eq!(live.downloaded, 1_600);
    assert!(
        recovered.flows.iter().any(|f| f.id == "closed-flow-1"),
        "closed flow from same session must remain retained"
    );
    assert_eq!(api.received_diagnostics().len(), 1);
    assert_eq!(api.received_diagnostics()[0][0].domain, "diag-after-err.example.test");

    // 4. Transient reasserting (`Connecting`) returning to the SAME connected_at must NOT clear flows.
    host.set_host_response(HostResponse {
        state: TunnelState::Connecting,
        revision: 2,
        ..HostResponse::default()
    });
    clock.advance_ms(1_000);
    let reassert = service.handle_request(ClientRequest::Status);
    assert_eq!(reassert.state, TunnelState::Connecting);
    assert_eq!(reassert.flows.len(), 2);

    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        uploaded: 1_600,
        downloaded: 3_200,
        connected_at: Some(t1),
        revision: 2,
        active_tcp: 1,
        partial: false,
        flows: vec![FlowRow {
            id: "live-flow-1".to_owned(),
            started_at: t1 + 100,
            ended_at: 0,
            domain: "keep-alive.example.test".to_owned(),
            rule: "AI 服务".to_owned(),
            policy: "AI 服务".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 900,
            downloaded: 1_800,
            count: 1,
            ..FlowRow::default()
        }],
        ..HostResponse::default()
    });
    clock.advance_ms(1_000);
    let after_reassert = service.handle_request(ClientRequest::Status);
    assert_eq!(after_reassert.flows.len(), 2);
    assert!(after_reassert.partial);

    // 5. Real crash into Error followed by a genuinely new tunnel (`connected_at == t2 != t1`)
    //    MUST clear the crashed session's flows and partial flag.
    host.set_host_response(HostResponse::error("Tunnel crashed unexpectedly"));
    clock.advance_ms(2_000);
    let crashed = service.handle_request(ClientRequest::Status);
    assert_eq!(crashed.state, TunnelState::Error);

    let t2 = t1 + 300_000;
    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        uploaded: 64,
        downloaded: 128,
        connected_at: Some(t2),
        revision: 2,
        active_tcp: 1,
        partial: false,
        flows: vec![FlowRow {
            id: "after-crash-flow".to_owned(),
            started_at: t2,
            ended_at: 0,
            domain: "new-after-crash.example.test".to_owned(),
            rule: "默认".to_owned(),
            policy: "默认".to_owned(),
            outbound: "直连".to_owned(),
            route: Vec::new(),
            uploaded: 64,
            downloaded: 128,
            count: 1,
            ..FlowRow::default()
        }],
        ..HostResponse::default()
    });
    clock.advance_ms(2_000);
    let after_crash = service.handle_request(ClientRequest::Status);
    assert_eq!(after_crash.state, TunnelState::Connected);
    assert!(!after_crash.partial);
    assert_eq!(after_crash.flows.len(), 1);
    assert_eq!(after_crash.flows[0].domain, "new-after-crash.example.test");
}

#[test]
fn request_json_localizes_errors_at_display_boundary_and_preserves_compatibility() {
    let (service, api, host, _state_store, _secret_store, clock) = make_harness(101);

    let parse_snap = |raw: &str| -> Snapshot {
        serde_json::from_str(&service.handle_request_json(raw)).expect("valid snapshot JSON")
    };

    // 1. Omitted locale and explicit "en" keep exact original English.
    let bad_login_default = parse_snap(
        r#"{"action":"login","email":"alice@example.test","password":"wrong"}"#,
    );
    assert_eq!(
        bad_login_default.error.as_deref(),
        Some("Invalid email or password.")
    );
    let bad_login_en = parse_snap(
        r#"{"action":"login","email":"alice@example.test","password":"wrong","locale":"en"}"#,
    );
    assert_eq!(
        bad_login_en.error.as_deref(),
        Some("Invalid email or password.")
    );

    // 2. Switching to "zh" / "zh-CN" translates login error and missing-field payload error.
    let bad_login_zh = parse_snap(
        r#"{"action":"login","email":"alice@example.test","password":"wrong","locale":"zh"}"#,
    );
    assert_eq!(bad_login_zh.error.as_deref(), Some("邮箱或密码错误。"));
    let invalid_payload_zh = parse_snap(r#"{"action":"login","email":"a@b","locale":"zh"}"#);
    assert!(
        invalid_payload_zh
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("请求参数无效：")),
        "unexpected error: {:?}",
        invalid_payload_zh.error
    );

    // 3. Unknown locale or non-string locale falls back cleanly to English.
    let empty_creds_fr = parse_snap(r#"{"action":"login","email":"","password":"","locale":"fr"}"#);
    assert_eq!(
        empty_creds_fr.error.as_deref(),
        Some("Please enter both email and password.")
    );
    let empty_creds_num = parse_snap(r#"{"action":"login","email":"","password":"","locale":42}"#);
    assert_eq!(
        empty_creds_num.error.as_deref(),
        Some("Please enter both email and password.")
    );

    // 4. Sign in with locale:"zh" succeeds normally; account/domain/flow labels stay untouched.
    let logged_in = parse_snap(
        r#"{"action":"login","email":"alice@example.test","password":"correct-horse-battery","locale":"zh"}"#,
    );
    assert_eq!(logged_in.error, None);
    assert_eq!(logged_in.account.as_deref(), Some("alice@example.test"));

    let t1 = 1_700_000_000_000u64;
    host.set_host_response(HostResponse {
        state: TunnelState::Connected,
        connected_at: Some(t1),
        revision: 1,
        active_tcp: 1,
        flows: vec![FlowRow {
            id: "f-1".to_owned(),
            started_at: t1,
            ended_at: 0,
            domain: "example.com".to_owned(),
            rule: "DIRECT".to_owned(),
            policy: "DIRECT".to_owned(),
            outbound: "JP-01".to_owned(),
            route: Vec::new(),
            uploaded: 10,
            downloaded: 20,
            count: 1,
            ..FlowRow::default()
        }],
        ..HostResponse::default()
    });
    let connected_zh = parse_snap(r#"{"action":"status","locale":"zh"}"#);
    assert_eq!(connected_zh.error, None);
    assert_eq!(connected_zh.flows[0].domain, "example.com");
    assert_eq!(connected_zh.flows[0].rule, "DIRECT");
    assert_eq!(connected_zh.flows[0].outbound, "JP-01");

    // 5. DingoHost.m errors re-render live when toggling zh <-> en without altering internal state.
    host.set_host_response(HostResponse::error(
        "System extension approval required: open System Settings -> General -> Login Items & Extensions (or Privacy & Security) to allow Dingo, then retry connecting.",
    ));
    let host_zh = parse_snap(r#"{"action":"status","locale":"zh-CN"}"#);
    assert_eq!(
        host_zh.error.as_deref(),
        Some("需要批准系统扩展：请打开“系统设置” -> “通用” -> “登录项与扩展”（或“隐私与安全性”）允许 Dingo，然后重新连接。")
    );
    let host_en = parse_snap(r#"{"action":"status","locale":"en"}"#);
    assert_eq!(
        host_en.error.as_deref(),
        Some("System extension approval required: open System Settings -> General -> Login Items & Extensions (or Privacy & Security) to allow Dingo, then retry connecting.")
    );

    // 6. Unrecognized opaque error is preserved verbatim.
    host.set_host_response(HostResponse::error("Opaque provider fault on node-tokyo-01"));
    let opaque_zh = parse_snap(r#"{"action":"status","locale":"zh"}"#);
    assert_eq!(
        opaque_zh.error.as_deref(),
        Some("Opaque provider fault on node-tokyo-01")
    );

    // 7. Server revocation (401) localizes cleanly in zh and stays exact English in en.
    api.revoke();
    clock.advance_ms(600_000);
    let revoked_zh = parse_snap(r#"{"action":"sync","locale":"zh"}"#);
    assert_eq!(
        revoked_zh.error.as_deref(),
        Some("登录会话已过期或被吊销，隧道已断开，请重新登录。")
    );
    assert_eq!(revoked_zh.account, None);
    let revoked_en = parse_snap(r#"{"action":"status"}"#);
    assert_eq!(
        revoked_en.error.as_deref(),
        Some("Session expired or was revoked. Tunnel disconnected; please sign in again.")
    );
}

#[test]
fn login_includes_sanitized_device_info_and_omits_when_absent_or_empty() {
    fn capture_login_body(device_info: Option<DeviceInfo>) -> serde_json::Value {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let api_url = format!("http://{addr}");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                let n = stream.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&raw[..pos]);
                    for line in headers.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_length
                {
                    break;
                }
            }
            let body = r#"{"token":"tok-1","account":"alice@example.test"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            let end = header_end.expect("HTTP headers");
            serde_json::from_slice(&raw[end..]).expect("valid login JSON")
        });

        let client = UreqApiClient::with_device_info(device_info);
        let resp = client
            .login(&api_url, "alice@example.test", "secret", "dev-123")
            .expect("login ok");
        assert_eq!(resp.account, "alice@example.test");
        server.join().unwrap()
    }

    // Populated & unsanitized deviceInfo -> sanitized top-level `deviceInfo` object.
    let with_info = capture_login_body(Some(DeviceInfo {
        name: Some(format!("  Studio\n{}\x00  ", "A".repeat(140))),
        model: Some("MacBook Pro\t\x7f".to_owned()),
        model_id: Some("Mac15,7".to_owned()),
        os: Some("macOS".to_owned()),
        os_version: Some("15.3.1".to_owned()),
        arch: Some("arm64".to_owned()),
        app_version: Some("1.4.3".to_owned()),
    }));
    assert_eq!(with_info["email"], "alice@example.test");
    assert_eq!(with_info["deviceId"], "dev-123");
    let info = with_info["deviceInfo"].as_object().expect("deviceInfo object");
    assert_eq!(info["name"].as_str().unwrap().chars().count(), 128);
    assert!(info["name"].as_str().unwrap().starts_with("StudioA"));
    assert_eq!(info["model"], "MacBook Pro");
    assert_eq!(info["modelId"], "Mac15,7");
    assert_eq!(info["os"], "macOS");
    assert_eq!(info["osVersion"], "15.3.1");
    assert_eq!(info["arch"], "arm64");
    assert_eq!(info["appVersion"], "1.4.3");

    // Explicit None -> `deviceInfo` key omitted completely (old-server & Linux compatible).
    let without_info = capture_login_body(None);
    assert!(without_info.get("deviceInfo").is_none());

    // All-empty / control-only fields -> collapses to None and omits `deviceInfo`.
    let empty_info = capture_login_body(Some(DeviceInfo {
        name: Some("  \r\n\t  ".to_owned()),
        model: Some("\0\x1f".to_owned()),
        ..DeviceInfo::default()
    }));
    assert!(empty_info.get("deviceInfo").is_none());
}
