//! Automated local integration test harness against a real `dingo-server` instance.
//!
//! Completely isolated from the user's macOS Keychain, app preferences, and Network Extension / VPN:
//! - Uses a fresh temporary directory (`FileStateStore` + `FileSecretStore`) instead of Keychain or `~/Library`.
//! - Uses an in-memory `RecordingHostBridge` that records `connect` / `reload` / `disconnect` calls without
//!   touching `NETunnelProviderManager`, `OSSystemExtensionManager`, or system routing.
//!
//! ## Mode 1: Fully self-contained against the local `dingo-server` binary (spawns on 127.0.0.1 ephemeral port)
//! ```sh
//! cargo test --test live_server_integration automated_local_dingo_server_e2e -- --ignored --nocapture
//! ```
//! (Optionally set `DINGO_SERVER_BIN=/path/to/dingo-server`; defaults to `../../server/target/debug/dingo-server`.)
//!
//! ## Mode 2: Against an already-running local `dingo-server`
//! ```sh
//! DINGO_TEST_API_URL=http://127.0.0.1:8787 \
//! DINGO_TEST_CONFIG_KEY=<base64-ed25519-pub> \
//! DINGO_TEST_EMAIL=test@example.test \
//! DINGO_TEST_PASSWORD=<test-password> \
//!   cargo test --test live_server_integration live_server_end_to_end_without_touching_keychain_or_vpn -- --ignored --nocapture
//! ```

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dingo_native::api::UreqApiClient;
use dingo_native::config::parse_operator_config;
use dingo_native::host::HostBridge;
use dingo_native::service::{DingoService, SystemClock};
use dingo_native::storage::{FileSecretStore, FileStateStore, SecretStore};
use dingo_native::types::{
    ClientRequest, DiagnosticConnection, HostAction, HostRequest, HostResponse, TunnelState,
};

struct RecordingHostBridge {
    state: Mutex<HostResponse>,
    actions: Mutex<Vec<HostRequest>>,
}

impl RecordingHostBridge {
    fn new() -> Self {
        Self {
            state: Mutex::new(HostResponse::default()),
            actions: Mutex::new(Vec::new()),
        }
    }

    fn bump_traffic(&self, uploaded: u64, downloaded: u64) {
        let mut st = self.state.lock().unwrap();
        st.uploaded = uploaded;
        st.downloaded = downloaded;
    }

    fn enqueue_diagnostics(&self, samples: Vec<DiagnosticConnection>) {
        let mut st = self.state.lock().unwrap();
        st.connections.extend(samples);
    }

    fn actions(&self) -> Vec<HostRequest> {
        self.actions.lock().unwrap().clone()
    }
}

impl HostBridge for RecordingHostBridge {
    fn request(&self, req: &HostRequest) -> HostResponse {
        self.actions.lock().unwrap().push(req.clone());
        let mut st = self.state.lock().unwrap();
        match req.action {
            HostAction::Connect => {
                st.state = TunnelState::Connected;
                st.connected_at = Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64,
                );
                st.revision = req.revision.unwrap_or(0);
                st.uploaded = 0;
                st.downloaded = 0;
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

struct ChildGuard {
    child: Child,
    cleanup_dir: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.cleanup_dir);
    }
}

fn run_server_cli(bin: &Path, data_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> String {
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir").arg(data_dir).args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin.display()));
    if let Some(input) = stdin_data {
        child
            .stdin
            .as_mut()
            .expect("stdin piped")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait cli");
    assert!(
        out.status.success(),
        "dingo-server {:?} failed (status={}):\nstdout: {}\nstderr: {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn find_server_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("DINGO_SERVER_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("ext/dingo-native under repo root");
    let debug_bin = repo_root.join("server/target/debug/dingo-server");
    if debug_bin.is_file() {
        return debug_bin;
    }
    repo_root.join("server/target/release/dingo-server")
}

fn wait_for_healthz(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let url = format!("http://{addr}/healthz");
    while Instant::now() < deadline {
        if let Ok(resp) = ureq::get(&url).call()
            && resp.status().as_u16() == 200
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for dingo-server /healthz at {url}");
}

#[test]
#[ignore = "spawns local dingo-server binary in temp dir on loopback; run with --ignored"]
fn automated_local_dingo_server_e2e() {
    let server_bin = find_server_binary();
    assert!(
        server_bin.is_file(),
        "dingo-server binary not found at {}; build server/ or set DINGO_SERVER_BIN",
        server_bin.display()
    );

    let root_tmp =
        std::env::temp_dir().join(format!("dingo-native-e2e-{}", uuid::Uuid::new_v4()));
    let server_dir = root_tmp.join("server-data");
    let client_dir = root_tmp.join("client-data");
    std::fs::create_dir_all(&server_dir).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    // Reserve an ephemeral free loopback port, then hand it to dingo-server.
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        probe.local_addr().unwrap().port()
    };
    let bind_addr = format!("127.0.0.1:{port}");
    let api_url = format!("http://{bind_addr}");

    // Ephemeral synthetic test credentials (never real credentials).
    let email = "e2e-user@example.test";
    let password = format!("pw-{}", uuid::Uuid::new_v4());
    let yaml_v1 = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
    let yaml_v2 = "mode: global\nproxies: []\nrules:\n  - MATCH,DIRECT\n";

    // 1. Initialize server, read public signing key, create test user and profile rev 1.
    run_server_cli(&server_bin, &server_dir, &["init"], None);
    let config_key = run_server_cli(&server_bin, &server_dir, &["key", "show"], None);
    run_server_cli(
        &server_bin,
        &server_dir,
        &["user", "create", "--email", email, "--password-stdin"],
        Some(&format!("{password}\n")),
    );
    run_server_cli(
        &server_bin,
        &server_dir,
        &["profile", "set", "--email", email, "--stdin"],
        Some(yaml_v1),
    );

    // 2. Spawn real dingo-server on loopback only; ChildGuard ensures kill + cleanup even on panic.
    let child = Command::new(&server_bin)
        .arg("--data-dir")
        .arg(&server_dir)
        .args(["serve", "--bind", &bind_addr])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dingo-server");
    let _guard = ChildGuard {
        child,
        cleanup_dir: root_tmp.clone(),
    };

    wait_for_healthz(&bind_addr, Duration::from_secs(10));

    // 3. Build completely isolated DingoService (no Keychain, no ~/Library, no macOS VPN).
    let operator = parse_operator_config(Some(&api_url), Some(&config_key));
    assert!(
        operator.is_configured(),
        "operator config invalid: {:?}",
        operator.unconfigured_reason()
    );
    let state_store = Arc::new(FileStateStore::new(client_dir.clone()));
    let secret_store = Arc::new(FileSecretStore::new(client_dir.clone()));
    let host = Arc::new(RecordingHostBridge::new());

    let service = DingoService::new(
        operator,
        Arc::new(UreqApiClient::new()),
        host.clone(),
        state_store,
        secret_store.clone(),
        Arc::new(SystemClock),
    );

    // 4. Reject invalid password.
    let bad_login = service.handle_request(ClientRequest::Login {
        email: email.to_owned(),
        password: "wrong-password".to_owned(),
    });
    assert!(bad_login.account.is_none());
    assert!(bad_login.error.is_some());

    // 5. Valid login -> stores token & verifies server's real Ed25519 signature for rev 1.
    let login = service.handle_request(ClientRequest::Login {
        email: email.to_owned(),
        password: password.clone(),
    });
    assert!(login.error.is_none(), "login failed: {:?}", login.error);
    assert_eq!(login.account.as_deref(), Some(email));
    assert_eq!(login.revision, 1);
    assert!(secret_store.get_token().unwrap().is_some());

    // 6. Connect -> forwards verified rev 1 YAML + expiresAt to RecordingHostBridge.
    let conn = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert_eq!(conn.revision, 1);
    assert!(conn.error.is_none());
    assert!(
        host.actions().iter().any(|a| a.action == HostAction::Connect
            && a.revision == Some(1)
            && a.expires_at.is_some_and(|e| e > 0)
            && a.yaml.as_deref() == Some(yaml_v1)),
        "expected verified rev 1 YAML + expiresAt delivered to host connect"
    );

    // 7. Operator updates profile to rev 2 -> Sync verifies rev 2 signature and live-reloads tunnel.
    run_server_cli(
        &server_bin,
        &server_dir,
        &["profile", "set", "--email", email, "--stdin"],
        Some(yaml_v2),
    );
    let synced = service.handle_request(ClientRequest::Sync);
    assert!(synced.error.is_none(), "sync failed: {:?}", synced.error);
    assert_eq!(synced.state, TunnelState::Connected);
    assert_eq!(synced.revision, 2);
    assert!(
        host.actions().iter().any(|a| a.action == HostAction::Reload
            && a.revision == Some(2)
            && a.expires_at.is_some_and(|e| e > 0)
            && a.yaml.as_deref() == Some(yaml_v2)),
        "expected verified rev 2 YAML + expiresAt delivered to host reload"
    );

    // 7b. Opt-in session diagnostics: enable, feed one synthetic completed TCP entry, poll status,
    //     and confirm real `POST /v1/diagnostics` persisted via `dingo-server report connections`.
    let diag_on = service.handle_request(ClientRequest::Diagnostics { enabled: true });
    assert!(diag_on.diagnostics);
    assert!(diag_on.error.is_none());
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    host.enqueue_diagnostics(vec![DiagnosticConnection {
        id: uuid::Uuid::new_v4().to_string(),
        started_at: now_ms.saturating_sub(2_000),
        ended_at: now_ms,
        domain: "diag-check.example.test".to_owned(),
        uploaded: 777,
        downloaded: 888,
        route: vec!["HK-01".to_owned(), "PROXY".to_owned()],
        ..DiagnosticConnection::default()
    }]);
    let diag_status = service.handle_request(ClientRequest::Status);
    assert!(diag_status.error.is_none());
    let conn_report = run_server_cli(
        &server_bin,
        &server_dir,
        &["report", "connections", "--email", email],
        None,
    );
    assert!(
        conn_report.contains("diag-check.example.test")
            && conn_report.contains("777")
            && conn_report.contains("888"),
        "expected server diagnostics report to include synthetic sample, got:\n{conn_report}"
    );

    // 8. Opt-in reporting: simulate traffic delta and disconnect -> server persists aggregate report.
    let rep_on = service.handle_request(ClientRequest::Reporting { enabled: true });
    assert!(rep_on.reporting);
    host.bump_traffic(12_345, 67_890);
    let disc = service.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc.state, TunnelState::Disconnected);
    assert!(disc.error.is_none());

    let summary = run_server_cli(
        &server_bin,
        &server_dir,
        &["report", "summary", "--email", email],
        None,
    );
    assert!(
        summary.contains("12345") && summary.contains("67890"),
        "expected server report summary to include uploaded=12345 and downloaded=67890, got:\n{summary}"
    );

    // 9. Reconnect, then operator revokes all device sessions -> Sync receives 401, disconnects & purges.
    let reconn = service.handle_request(ClientRequest::Connect);
    assert_eq!(reconn.state, TunnelState::Connected);
    run_server_cli(
        &server_bin,
        &server_dir,
        &["device", "revoke", "--email", email, "--all"],
        None,
    );
    let revoked = service.handle_request(ClientRequest::Sync);
    assert_eq!(revoked.state, TunnelState::Disconnected);
    assert!(revoked.account.is_none());
    assert!(revoked.error.as_deref().unwrap_or("").contains("revoked"));
    assert!(secret_store.get_token().unwrap().is_none());
    assert!(secret_store.get_config().unwrap().is_none());

    // 10. Sign in again and explicitly logout -> server revokes token via POST /v1/logout.
    let relogin = service.handle_request(ClientRequest::Login {
        email: email.to_owned(),
        password,
    });
    assert!(relogin.error.is_none(), "relogin failed: {:?}", relogin.error);
    let out = service.handle_request(ClientRequest::Logout);
    assert!(out.account.is_none());
    assert!(out.error.is_none(), "logout failed: {:?}", out.error);
    assert!(secret_store.get_token().unwrap().is_none());
}

#[test]
#[ignore = "spawns local dingo-server 1.3 binary and tests realtime WS push, live watch, and revocation"]
fn automated_local_dingo_server_realtime_ws_e2e() {
    let server_bin = find_server_binary();
    assert!(
        server_bin.is_file(),
        "dingo-server binary not found at {}; build server/ or set DINGO_SERVER_BIN",
        server_bin.display()
    );

    let root_tmp =
        std::env::temp_dir().join(format!("dingo-native-ws-e2e-{}", uuid::Uuid::new_v4()));
    let server_dir = root_tmp.join("server-data");
    let client_dir = root_tmp.join("client-data");
    std::fs::create_dir_all(&server_dir).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        probe.local_addr().unwrap().port()
    };
    let bind_addr = format!("127.0.0.1:{port}");
    let api_url = format!("http://{bind_addr}");

    let email = "ws-e2e@example.test";
    let password = format!("pw-{}", uuid::Uuid::new_v4());
    let admin_token = format!("adm-{}", uuid::Uuid::new_v4());
    let yaml_v1 = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
    let yaml_v2 = "mode: global\nproxies: []\nrules:\n  - MATCH,DIRECT\n";

    run_server_cli(&server_bin, &server_dir, &["init"], None);
    let config_key = run_server_cli(&server_bin, &server_dir, &["key", "show"], None);
    run_server_cli(
        &server_bin,
        &server_dir,
        &["user", "create", "--email", email, "--password-stdin"],
        Some(&format!("{password}\n")),
    );
    run_server_cli(
        &server_bin,
        &server_dir,
        &["profile", "set", "--email", email, "--stdin"],
        Some(yaml_v1),
    );

    let child = Command::new(&server_bin)
        .arg("--data-dir")
        .arg(&server_dir)
        .args(["serve", "--bind", &bind_addr])
        .env("DINGO_ADMIN_TOKEN", &admin_token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dingo-server");
    let _guard = ChildGuard {
        child,
        cleanup_dir: root_tmp.clone(),
    };
    wait_for_healthz(&bind_addr, Duration::from_secs(10));

    let operator = parse_operator_config(Some(&api_url), Some(&config_key));
    let state_store = Arc::new(FileStateStore::new(client_dir.clone()));
    let secret_store = Arc::new(FileSecretStore::new(client_dir.clone()));
    let host = Arc::new(RecordingHostBridge::new());

    let service = Arc::new(DingoService::new(
        operator,
        Arc::new(UreqApiClient::new()),
        host.clone(),
        state_store,
        secret_store.clone(),
        Arc::new(SystemClock),
    ));
    service.start_realtime();

    let login = service.handle_request(ClientRequest::Login {
        email: email.to_owned(),
        password,
    });
    assert!(login.error.is_none(), "login failed: {:?}", login.error);
    let conn = service.handle_request(ClientRequest::Connect);
    assert_eq!(conn.state, TunnelState::Connected);
    assert_eq!(conn.revision, 1);

    let live_url = format!("{api_url}/admin/api/live?watch=1");
    let auth_header = format!("Bearer {admin_token}");
    let poll_live = || -> serde_json::Value {
        let mut resp = ureq::get(&live_url)
            .header("Authorization", &auth_header)
            .call()
            .expect("GET /admin/api/live");
        assert_eq!(resp.status().as_u16(), 200);
        serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap()
    };

    // 1. Wait for client WS heartbeat to mark device online at rev 1.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let live = poll_live();
        if live["devices"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|d| d["email"] == email && d["online"] == true && d["revision"] == 1))
        {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for online device: {live}");
        thread::sleep(Duration::from_millis(100));
    }

    // 2. Push profile rev 2 via CLI -> server DB watcher pushes `config.updated`, client reloads
    //    autonomously WITHOUT calling ClientRequest::Sync, and reports `config.applied` rev 2.
    run_server_cli(
        &server_bin,
        &server_dir,
        &["profile", "set", "--email", email, "--stdin"],
        Some(yaml_v2),
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let live = poll_live();
        if live["devices"].as_array().is_some_and(|arr| {
            arr.iter().any(|d| {
                d["email"] == email
                    && d["online"] == true
                    && d["revision"] == 2
                    && d["applyStatus"] == "applied"
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for autonomous WS config reload to rev 2: {live}"
        );
        thread::sleep(Duration::from_millis(150));
    }
    assert!(
        host.actions()
            .iter()
            .any(|a| a.action == HostAction::Reload && a.revision == Some(2) && a.yaml.as_deref() == Some(yaml_v2))
    );

    // 2b. Synthetic completed samples with long route hops travel host bridge -> core ->
    //     `/v1/diagnostics` -> Admin API: 65 and 128 characters arrive whole, 129 is dropped by
    //     the client without costing the rest of the batch.
    assert!(
        service
            .handle_request(ClientRequest::Diagnostics { enabled: true })
            .diagnostics
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    host.enqueue_diagnostics(
        [65, 128, 129]
            .into_iter()
            .map(|chars| DiagnosticConnection {
                id: uuid::Uuid::new_v4().to_string(),
                started_at: now_ms - 2_000,
                ended_at: now_ms,
                domain: format!("hop{chars}.example.test"),
                route: vec!["组".repeat(chars), "PROXY".to_owned()],
                ..DiagnosticConnection::default()
            })
            .collect(),
    );
    assert!(
        service
            .handle_request(ClientRequest::Status)
            .error
            .is_none()
    );
    let connections_url = format!("{api_url}/admin/api/connections?domain=example.test");
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let mut resp = ureq::get(&connections_url)
            .header("Authorization", &auth_header)
            .call()
            .expect("GET /admin/api/connections");
        let body: serde_json::Value =
            serde_json::from_str(&resp.body_mut().read_to_string().unwrap()).unwrap();
        if body["total"] == 2 {
            let mut hops: Vec<usize> = body["connections"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["route"][0].as_str().unwrap().chars().count())
                .collect();
            hops.sort_unstable();
            assert_eq!(hops, [65, 128], "{body}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for long-hop samples: {body}"
        );
        thread::sleep(Duration::from_millis(100));
    }

    // 3. Revoke device via CLI -> server pushes `session.revoked`, client disconnects & wipes token autonomously.
    run_server_cli(
        &server_bin,
        &server_dir,
        &["device", "revoke", "--email", email, "--all"],
        None,
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    while secret_store.get_token().unwrap().is_some() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for autonomous WS revocation"
        );
        thread::sleep(Duration::from_millis(100));
    }
    let after = service.handle_request(ClientRequest::Status);
    assert_eq!(after.state, TunnelState::Disconnected);
    assert!(after.account.is_none());
    assert!(after.error.as_deref().unwrap_or("").contains("revoked"));
}

#[test]
#[ignore = "requires a running local dingo-server and DINGO_TEST_* env vars"]
fn live_server_end_to_end_without_touching_keychain_or_vpn() {
    let api_url = std::env::var("DINGO_TEST_API_URL")
        .or_else(|_| std::env::var("DINGO_API_URL"))
        .expect("set DINGO_TEST_API_URL (e.g. http://127.0.0.1:8787)");
    let config_key = std::env::var("DINGO_TEST_CONFIG_KEY")
        .or_else(|_| std::env::var("DINGO_CONFIG_KEY"))
        .expect("set DINGO_TEST_CONFIG_KEY");
    let email = std::env::var("DINGO_TEST_EMAIL").expect("set DINGO_TEST_EMAIL");
    let password = std::env::var("DINGO_TEST_PASSWORD").expect("set DINGO_TEST_PASSWORD");

    let operator = parse_operator_config(Some(&api_url), Some(&config_key));
    assert!(
        operator.is_configured(),
        "invalid operator test config: {:?}",
        operator.unconfigured_reason()
    );

    let tmp_dir =
        std::env::temp_dir().join(format!("dingo-live-e2e-{}", uuid::Uuid::new_v4()));
    let state_store = Arc::new(FileStateStore::new(tmp_dir.clone()));
    let secret_store = Arc::new(FileSecretStore::new(tmp_dir.clone()));
    let host = Arc::new(RecordingHostBridge::new());

    let service = DingoService::new(
        operator,
        Arc::new(UreqApiClient::new()),
        host.clone(),
        state_store,
        secret_store.clone(),
        Arc::new(SystemClock),
    );

    let login = service.handle_request(ClientRequest::Login {
        email: email.clone(),
        password,
    });
    assert!(login.configured);
    assert!(login.error.is_none(), "login failed: {:?}", login.error);
    assert!(login.account.is_some());
    assert!(login.revision > 0, "expected positive config revision after login");
    assert!(secret_store.get_token().unwrap().is_some());

    let connect = service.handle_request(ClientRequest::Connect);
    assert_eq!(connect.state, TunnelState::Connected);
    assert!(connect.error.is_none(), "connect failed: {:?}", connect.error);
    assert!(
        host.actions()
            .iter()
            .any(|a| a.action == HostAction::Connect && a.yaml.as_deref().is_some_and(|y| !y.is_empty())),
        "expected verified YAML passed to host connect"
    );

    let sync = service.handle_request(ClientRequest::Sync);
    assert!(sync.error.is_none(), "sync failed: {:?}", sync.error);
    assert!(sync.revision >= connect.revision);

    let rep = service.handle_request(ClientRequest::Reporting { enabled: true });
    assert!(rep.reporting);
    host.bump_traffic(1024, 2048);
    let disc = service.handle_request(ClientRequest::Disconnect);
    assert_eq!(disc.state, TunnelState::Disconnected);
    assert!(disc.error.is_none(), "disconnect failed: {:?}", disc.error);

    let logout = service.handle_request(ClientRequest::Logout);
    assert!(logout.account.is_none());
    assert!(logout.error.is_none(), "logout failed: {:?}", logout.error);
    assert!(secret_store.get_token().unwrap().is_none());
    assert!(secret_store.get_config().unwrap().is_none());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
