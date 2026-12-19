use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

use dingo_server::api::{
    build_router, AppState, ConfigResponse, DiagnosticsResponse, LoginResponse, ReportResponse,
    ServiceResponse,
};
use dingo_server::crypto::{
    hash_password, verify_config_signature, verify_password, AdminTokenVerifier, ProfileSigner,
};
use dingo_server::store::{
    DiagnosticConnectionInput, Store, DIAGNOSTICS_RETENTION_MS, SIGNING_KEY_FILENAME,
};

fn test_app() -> (TempDir, Store, Arc<ProfileSigner>, axum::Router) {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_in_dir(dir.path()).expect("open store");
    let (signer, created) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).expect("signer");
    assert!(created);
    let signer = Arc::new(signer);
    let router = build_router(AppState::new(store.clone(), signer.clone(), 3600, None));
    (dir, store, signer, router)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json_val)
}

#[test]
fn password_hashing_uses_argon2id_with_unique_salts() {
    let h1 = hash_password("correct-horse-battery-staple").unwrap();
    let h2 = hash_password("correct-horse-battery-staple").unwrap();
    assert!(h1.starts_with("$argon2id$"));
    assert_ne!(h1, h2);
    assert!(verify_password("correct-horse-battery-staple", &h1));
    assert!(!verify_password("wrong-password", &h1));
}

#[tokio::test]
async fn login_config_signature_and_device_binding() {
    let (_dir, store, signer, app) = test_app();

    let pw_hash = hash_password("s3cr3t-passphrase!").unwrap();
    store.create_user("Alice@Example.COM", &pw_hash).unwrap();

    let dev_a = Uuid::new_v4().to_string();
    let dev_b = Uuid::new_v4().to_string();

    // Wrong password -> 401
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "wrong",
            "deviceId": dev_a
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unknown account -> 401
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "nobody@example.com",
            "password": "s3cr3t-passphrase!",
            "deviceId": dev_a
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Newline injection in deviceId -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "s3cr3t-passphrase!",
            "deviceId": "dev\n999"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid login device A
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "  ALICE@example.com ",
            "password": "s3cr3t-passphrase!",
            "deviceId": dev_a
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let login_a: LoginResponse = serde_json::from_value(body).unwrap();
    assert_eq!(login_a.account, "alice@example.com");
    assert!(login_a.token.len() >= 32);

    // Profile not yet set -> 404 (distinct from 401)
    let (status, _) = send_json(&app, Method::GET, "/v1/config", Some(&login_a.token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Set verbatim YAML WITHOUT trailing newline to test exact signature wire contract
    let yaml_v1 = "mixed-port: 0\nmode: rule\nproxies:\n  - name: edge\n    type: direct";
    let p1 = store.set_profile("alice@example.com", yaml_v1).unwrap();
    assert_eq!(p1.revision, 1);

    let (status, body) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_a.token), None).await;
    assert_eq!(status, StatusCode::OK);
    let cfg_a: ConfigResponse = serde_json::from_value(body).unwrap();
    assert_eq!(cfg_a.revision, 1);
    assert_eq!(cfg_a.device_id, dev_a);
    assert_eq!(cfg_a.yaml, yaml_v1);
    assert!(cfg_a.expires_at > 0);

    // Verify raw Ed25519 signature directly using independent verification logic
    let pub_b64 = signer.public_key_base64();
    let pub_raw = STANDARD.decode(&pub_b64).unwrap();
    assert_eq!(pub_raw.len(), 32);
    let vk = VerifyingKey::from_bytes(&pub_raw.try_into().unwrap()).unwrap();
    let sig_raw = STANDARD.decode(&cfg_a.signature).unwrap();
    let sig = Signature::from_bytes(&sig_raw.try_into().unwrap());
    let expected_msg = format!(
        "dingo-v1\n{}\n{}\n{}\n{}",
        cfg_a.device_id, cfg_a.revision, cfg_a.expires_at, cfg_a.yaml
    );
    vk.verify(expected_msg.as_bytes(), &sig)
        .expect("raw Ed25519 wire signature must verify");
    verify_config_signature(
        &pub_b64,
        &cfg_a.device_id,
        cfg_a.revision,
        cfg_a.expires_at,
        &cfg_a.yaml,
        &cfg_a.signature,
    )
    .unwrap();

    // Tampered YAML or deviceId must fail verification
    assert!(verify_config_signature(
        &pub_b64,
        &dev_b,
        cfg_a.revision,
        cfg_a.expires_at,
        &cfg_a.yaml,
        &cfg_a.signature,
    )
    .is_err());
    assert!(verify_config_signature(
        &pub_b64,
        &cfg_a.device_id,
        cfg_a.revision,
        cfg_a.expires_at,
        &format!("{}\n", cfg_a.yaml),
        &cfg_a.signature,
    )
    .is_err());

    // Login second device B -> independent token & device-bound config
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "s3cr3t-passphrase!",
            "deviceId": dev_b
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let login_b: LoginResponse = serde_json::from_value(body).unwrap();
    assert_ne!(login_a.token, login_b.token);

    // Update profile WITH trailing newline -> revision bumps to 2
    let yaml_v2 = "mode: global\n# trailing newline preserved\n";
    let p2 = store.set_profile("alice@example.com", yaml_v2).unwrap();
    assert_eq!(p2.revision, 2);

    let (status, body) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_b.token), None).await;
    assert_eq!(status, StatusCode::OK);
    let cfg_b: ConfigResponse = serde_json::from_value(body).unwrap();
    assert_eq!(cfg_b.revision, 2);
    assert_eq!(cfg_b.device_id, dev_b);
    assert_eq!(cfg_b.yaml, yaml_v2);
    verify_config_signature(
        &pub_b64,
        &cfg_b.device_id,
        cfg_b.revision,
        cfg_b.expires_at,
        &cfg_b.yaml,
        &cfg_b.signature,
    )
    .unwrap();

    // Bump revision without modifying YAML -> revision 3
    let p3 = store.bump_profile_revision("alice@example.com").unwrap();
    assert_eq!(p3.revision, 3);
    assert_eq!(p3.yaml, yaml_v2);

    // Re-login device A rotates device A's token and revokes its old token
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "s3cr3t-passphrase!",
            "deviceId": dev_a
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let login_a2: LoginResponse = serde_json::from_value(body).unwrap();

    let (status, _) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_a.token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_a2.token), None).await;
    assert_eq!(status, StatusCode::OK);
    let cfg_a2: ConfigResponse = serde_json::from_value(body).unwrap();
    assert_eq!(cfg_a2.revision, 3);

    // Logout device A revokes device A2 only; device B remains active
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/logout",
        Some(&login_a2.token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_a2.token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_b.token), None).await;
    assert_eq!(status, StatusCode::OK);

    // Operator revokes device B -> immediate 401
    let revoked = store.revoke_device(&dev_b, Some("alice@example.com")).unwrap();
    assert_eq!(revoked, 1);
    let (status, _) =
        send_json(&app, Method::GET, "/v1/config", Some(&login_b.token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reports_are_idempotent_and_isolated_per_device() {
    let (_dir, store, _signer, app) = test_app();

    let h1 = hash_password("alice-pass-123").unwrap();
    let h2 = hash_password("bob-pass-123").unwrap();
    store.create_user("alice@example.com", &h1).unwrap();
    store.create_user("bob@example.com", &h2).unwrap();

    let dev_alice = Uuid::new_v4().to_string();
    let dev_bob = Uuid::new_v4().to_string();

    let (_, body_a) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "alice-pass-123", "deviceId": dev_alice})),
    )
    .await;
    let tok_alice = serde_json::from_value::<LoginResponse>(body_a).unwrap().token;

    let (_, body_b) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "bob@example.com", "password": "bob-pass-123", "deviceId": dev_bob})),
    )
    .await;
    let tok_bob = serde_json::from_value::<LoginResponse>(body_b).unwrap().token;

    let rep_id_1 = Uuid::new_v4().to_string();
    let payload_1 = json!({
        "id": rep_id_1,
        "revision": 2,
        "startedAt": 1700000000000i64,
        "endedAt": 1700000060000i64,
        "uploaded": 1500,
        "downloaded": 4500
    });

    // First submit -> inserted
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_alice),
        Some(payload_1.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r1: ReportResponse = serde_json::from_value(body).unwrap();
    assert!(r1.ok);
    assert!(!r1.duplicate);

    // Retry exact same report from same device -> 200 duplicate, no double count
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_alice),
        Some(payload_1.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let r1_dup: ReportResponse = serde_json::from_value(body).unwrap();
    assert!(r1_dup.ok);
    assert!(r1_dup.duplicate);

    // Different user reusing same report UUID -> 409 Conflict
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_bob),
        Some(payload_1),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Invalid UUID -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_alice),
        Some(json!({
            "id": "not-a-uuid",
            "revision": 1,
            "startedAt": 1000,
            "endedAt": 2000,
            "uploaded": 1,
            "downloaded": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // endedAt < startedAt -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_alice),
        Some(json!({
            "id": Uuid::new_v4().to_string(),
            "revision": 1,
            "startedAt": 5000,
            "endedAt": 4000,
            "uploaded": 1,
            "downloaded": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Second distinct report for Alice
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/reports",
        Some(&tok_alice),
        Some(json!({
            "id": Uuid::new_v4().to_string(),
            "revision": 2,
            "startedAt": 1700000060000i64,
            "endedAt": 1700000120000i64,
            "uploaded": 500,
            "downloaded": 1500
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let summary = store
        .summarize_reports(Some("alice@example.com"), None)
        .unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].report_count, 2);
    assert_eq!(summary[0].total_uploaded_bytes, 2000);
    assert_eq!(summary[0].total_downloaded_bytes, 6000);
}

struct ForegroundServerGuard {
    child: Child,
    base_url: String,
}

impl ForegroundServerGuard {
    fn spawn(data_dir: &Path) -> Self {
        let bin = env!("CARGO_BIN_EXE_dingo-server");
        let mut child = Command::new(bin)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("serve")
            .arg("--bind")
            .arg("127.0.0.1:0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn foreground dingo-server");

        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut base_url = None;
        for _ in 0..20 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read server stdout");
            if n == 0 {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix("dingo-server listening on ") {
                base_url = Some(rest.to_string());
                break;
            }
        }
        let base_url = base_url.expect("server did not print listening address");
        Self { child, base_url }
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ForegroundServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_cli(data_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> std::process::Output {
    let bin = env!("CARGO_BIN_EXE_dingo-server");
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir").arg(data_dir).args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn dingo-server cli");
    if let Some(input) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("wait cli")
}

#[tokio::test]
async fn cli_end_to_end_and_foreground_serve_persistence() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("state");

    // 1. init & key show
    let out = run_cli(&data_dir, &["init"], None);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_meta = fs::metadata(data_dir.join(SIGNING_KEY_FILENAME)).unwrap();
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    }

    let out_key = run_cli(&data_dir, &["key", "show"], None);
    assert!(out_key.status.success());
    let pub_key = String::from_utf8(out_key.stdout).unwrap().trim().to_string();
    assert_eq!(STANDARD.decode(&pub_key).unwrap().len(), 32);

    // 2. user create via --password-stdin (verify secret is never printed)
    let secret_pw = "ultra-secret-operator-pw-99";
    let out_user = run_cli(
        &data_dir,
        &["user", "create", "--email", "op@dingo.local", "--password-stdin"],
        Some(&format!("{secret_pw}\n")),
    );
    assert!(
        out_user.status.success(),
        "user create failed: {}",
        String::from_utf8_lossy(&out_user.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_user.stdout).contains(secret_pw));
    assert!(!String::from_utf8_lossy(&out_user.stderr).contains(secret_pw));

    // 3. profile set from file
    let yaml_file = tmp.path().join("meow.yaml");
    let raw_yaml = "mixed-port: 0\nlog-level: warning\nproxies:\n  - name: p1\n    type: direct\n";
    fs::write(&yaml_file, raw_yaml).unwrap();

    let out_prof = run_cli(
        &data_dir,
        &[
            "profile",
            "set",
            "--email",
            "op@dingo.local",
            "--file",
            yaml_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(out_prof.status.success());
    assert!(String::from_utf8_lossy(&out_prof.stdout).contains("revision=1"));
    // Metadata output must not dump raw YAML by default
    assert!(!String::from_utf8_lossy(&out_prof.stdout).contains("mixed-port"));

    // 4. Start foreground server on an ephemeral loopback port
    let srv1 = ForegroundServerGuard::spawn(&data_dir);
    let base_url1 = srv1.base_url.clone();

    let client = reqwest::Client::new();

    // Health check
    let health = client.get(format!("{base_url1}/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Public service discovery returns only publicKey matching `key show` with no-store
    let svc_http = client
        .get(format!("{base_url1}/v1/service"))
        .send()
        .await
        .unwrap();
    assert_eq!(svc_http.status(), StatusCode::OK);
    assert_eq!(
        svc_http
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let svc_json: Value = svc_http.json().await.unwrap();
    let svc_obj = svc_json.as_object().unwrap();
    assert_eq!(svc_obj.len(), 1);
    assert_eq!(svc_obj.get("publicKey").and_then(Value::as_str), Some(pub_key.as_str()));

    // Login over HTTP
    let device_id = Uuid::new_v4().to_string();
    let login_resp: LoginResponse = client
        .post(format!("{base_url1}/v1/login"))
        .json(&json!({
            "email": "op@dingo.local",
            "password": secret_pw,
            "deviceId": device_id
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(login_resp.account, "op@dingo.local");

    // Fetch & verify signed config over HTTP
    let cfg: ConfigResponse = client
        .get(format!("{base_url1}/v1/config"))
        .bearer_auth(&login_resp.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg.revision, 1);
    assert_eq!(cfg.yaml, raw_yaml);
    verify_config_signature(
        &pub_key,
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .unwrap();

    // Submit report twice (idempotent)
    let report_id = Uuid::new_v4().to_string();
    for expected_dup in [false, true] {
        let rep: ReportResponse = client
            .post(format!("{base_url1}/v1/reports"))
            .bearer_auth(&login_resp.token)
            .json(&json!({
                "id": report_id,
                "revision": 1,
                "startedAt": 1700001000000i64,
                "endedAt": 1700001060000i64,
                "uploaded": 2048,
                "downloaded": 8192
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(rep.ok);
        assert_eq!(rep.duplicate, expected_dup);
    }

    // Submit opt-in TCP diagnostics twice (idempotent)
    let diag_id = Uuid::new_v4().to_string();
    for (expected_accepted, expected_dup) in [(1, 0), (0, 1)] {
        let diag: DiagnosticsResponse = client
            .post(format!("{base_url1}/v1/diagnostics"))
            .bearer_auth(&login_resp.token)
            .json(&json!({
                "connections": [{
                    "id": diag_id,
                    "startedAt": 1700001000000i64,
                    "endedAt": 1700001002500i64,
                    "domain": "Example.COM.",
                    "uploaded": 512,
                    "downloaded": 4096,
                    "route": ["HK-01", "PROXY"]
                }]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(diag.ok);
        assert_eq!(diag.accepted, expected_accepted);
        assert_eq!(diag.duplicates, expected_dup);
    }

    // CLI device list must show deviceId and never leak bearer token
    let out_devs = run_cli(&data_dir, &["device", "list"], None);
    assert!(out_devs.status.success());
    let devs_stdout = String::from_utf8(out_devs.stdout).unwrap();
    assert!(devs_stdout.contains(&device_id));
    assert!(!devs_stdout.contains(&login_resp.token));

    // CLI report summary
    let out_rep = run_cli(&data_dir, &["report", "summary"], None);
    assert!(out_rep.status.success());
    let rep_stdout = String::from_utf8(out_rep.stdout).unwrap();
    assert!(rep_stdout.contains("reports=1"));
    assert!(rep_stdout.contains("uploaded_bytes=2048"));
    assert!(rep_stdout.contains("downloaded_bytes=8192"));

    // CLI report connections
    let out_conn = run_cli(
        &data_dir,
        &["report", "connections", "--email", "op@dingo.local"],
        None,
    );
    assert!(out_conn.status.success());
    let conn_stdout = String::from_utf8(out_conn.stdout).unwrap();
    assert!(conn_stdout.contains("example.com"));
    assert!(conn_stdout.contains("HK-01>PROXY"));
    assert!(conn_stdout.contains("4096"));

    // 5. Stop foreground server and start a fresh instance on the same data_dir
    srv1.stop();
    let srv2 = ForegroundServerGuard::spawn(&data_dir);
    let base_url2 = srv2.base_url.clone();

    // Existing token & signing key & profile revision persist across restart
    let cfg_after_restart: ConfigResponse = client
        .get(format!("{base_url2}/v1/config"))
        .bearer_auth(&login_resp.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_after_restart.revision, 1);
    verify_config_signature(
        &pub_key,
        &cfg_after_restart.device_id,
        cfg_after_restart.revision,
        cfg_after_restart.expires_at,
        &cfg_after_restart.yaml,
        &cfg_after_restart.signature,
    )
    .unwrap();

    // 6. Operator revokes device via CLI -> immediate 401 on live server (including diagnostics)
    let out_rev = run_cli(
        &data_dir,
        &["device", "revoke", "--device-id", &device_id],
        None,
    );
    assert!(out_rev.status.success());

    let rev_resp = client
        .get(format!("{base_url2}/v1/config"))
        .bearer_auth(&login_resp.token)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::UNAUTHORIZED);

    let rev_diag = client
        .post(format!("{base_url2}/v1/diagnostics"))
        .bearer_auth(&login_resp.token)
        .json(&json!({ "connections": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_diag.status(), StatusCode::UNAUTHORIZED);

    srv2.stop();
}

#[tokio::test]
async fn user_disable_password_reset_and_logout_empty_body() {
    let (_dir, store, _signer, app) = test_app();

    let h1 = hash_password("initial-password-1").unwrap();
    store.create_user("bob@example.com", &h1).unwrap();
    store
        .set_profile("bob@example.com", "mode: rule\n")
        .unwrap();

    let dev = Uuid::new_v4().to_string();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "bob@example.com",
            "password": "initial-password-1",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tok1 = serde_json::from_value::<LoginResponse>(body).unwrap().token;

    // Missing Authorization header -> 401
    let (status, _) = send_json(&app, Method::GET, "/v1/config", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Disable user revokes session and blocks login
    let revoked = store.set_user_disabled("bob@example.com", true).unwrap();
    assert_eq!(revoked, 1);

    let (status, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok1), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "bob@example.com",
            "password": "initial-password-1",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Re-enable user and login again
    store.set_user_disabled("bob@example.com", false).unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "bob@example.com",
            "password": "initial-password-1",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tok2 = serde_json::from_value::<LoginResponse>(body).unwrap().token;

    // Password reset revokes active sessions and accepts new password
    let h2 = hash_password("rotated-password-2").unwrap();
    let revoked = store.set_user_password("bob@example.com", &h2, true).unwrap();
    assert_eq!(revoked, 1);

    let (status, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok2), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "bob@example.com",
            "password": "initial-password-1",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "bob@example.com",
            "password": "rotated-password-2",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tok3 = serde_json::from_value::<LoginResponse>(body).unwrap().token;

    // Logout with empty body succeeds and revokes session
    let (status, _) = send_json(&app, Method::POST, "/v1/logout", Some(&tok3), None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok3), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn diagnostics_endpoint_auth_idempotency_validation_and_limits() {
    let (_dir, store, _signer, app) = test_app();

    let h = hash_password("diag-pw-123").unwrap();
    store.create_user("alice@example.com", &h).unwrap();
    store.create_user("bob@example.com", &h).unwrap();

    let dev_a1 = Uuid::new_v4().to_string();
    let dev_a2 = Uuid::new_v4().to_string();
    let dev_b1 = Uuid::new_v4().to_string();

    let (_, b) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email":"alice@example.com","password":"diag-pw-123","deviceId":dev_a1})),
    )
    .await;
    let tok_a1 = serde_json::from_value::<LoginResponse>(b).unwrap().token;

    let (_, b) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email":"alice@example.com","password":"diag-pw-123","deviceId":dev_a2})),
    )
    .await;
    let tok_a2 = serde_json::from_value::<LoginResponse>(b).unwrap().token;

    let (_, b) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email":"bob@example.com","password":"diag-pw-123","deviceId":dev_b1})),
    )
    .await;
    let tok_b1 = serde_json::from_value::<LoginResponse>(b).unwrap().token;

    // Unauthenticated POST -> 401
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/diagnostics",
        None,
        Some(json!({"connections": []})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // No user-facing read endpoint: GET /v1/diagnostics -> 405
    let (status, _) = send_json(&app, Method::GET, "/v1/diagnostics", Some(&tok_a1), None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    // Valid batch with intra-batch duplicate & domain normalization
    let shared_id = Uuid::new_v4().to_string();
    let second_id = Uuid::new_v4().to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/diagnostics")
        .header(header::AUTHORIZATION, format!("Bearer {tok_a1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "connections": [
                    {
                        "id": shared_id,
                        "startedAt": 1700000000000i64,
                        "endedAt": 1700000001200i64,
                        "domain": "API.Example.COM.",
                        "uploaded": 100,
                        "downloaded": 200,
                        "route": ["HK-01", "PROXY"]
                    },
                    {
                        "id": shared_id,
                        "startedAt": 1700000000000i64,
                        "endedAt": 1700000001200i64,
                        "domain": "api.example.com",
                        "uploaded": 100,
                        "downloaded": 200,
                        "route": ["HK-01", "PROXY"]
                    },
                    {
                        "id": second_id,
                        "startedAt": 1700000002000i64,
                        "endedAt": 1700000002500i64,
                        "domain": "example.org",
                        "uploaded": 300,
                        "downloaded": 400,
                        "route": ["DIRECT"]
                    }
                ]
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let parsed: DiagnosticsResponse =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(parsed.ok);
    assert_eq!(parsed.accepted, 2);
    assert_eq!(parsed.duplicates, 1);

    // Re-submitting same id from same (account, device) -> duplicate
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/v1/diagnostics",
        Some(&tok_a1),
        Some(json!({
            "connections": [{
                "id": shared_id,
                "startedAt": 1700000000000i64,
                "endedAt": 1700000001200i64,
                "domain": "api.example.com",
                "uploaded": 100,
                "downloaded": 200,
                "route": ["HK-01", "PROXY"]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: DiagnosticsResponse = serde_json::from_value(body).unwrap();
    assert_eq!(parsed.accepted, 0);
    assert_eq!(parsed.duplicates, 1);

    // Same UUID from another device of same account & another account -> independent (idempotent per-account/per-device/id)
    for tok in [&tok_a2, &tok_b1] {
        let (status, body) = send_json(
            &app,
            Method::POST,
            "/v1/diagnostics",
            Some(tok),
            Some(json!({
                "connections": [{
                    "id": shared_id,
                    "startedAt": 1700000000000i64,
                    "endedAt": 1700000001200i64,
                    "domain": "api.example.com",
                    "uploaded": 100,
                    "downloaded": 200,
                    "route": ["香港-01", "PROXY"]
                }]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: DiagnosticsResponse = serde_json::from_value(body).unwrap();
        assert_eq!(parsed.accepted, 1);
        assert_eq!(parsed.duplicates, 0);
    }

    // Batch > 32 -> 400
    let too_many: Vec<Value> = (0..33)
        .map(|i| {
            json!({
                "id": Uuid::new_v4().to_string(),
                "startedAt": 1700000000000i64 + i,
                "endedAt": 1700000000100i64 + i,
                "domain": "example.com",
                "uploaded": 1,
                "downloaded": 2,
                "route": ["DIRECT"]
            })
        })
        .collect();
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/diagnostics",
        Some(&tok_a1),
        Some(json!({"connections": too_many})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Oversized body (> 64 KiB) -> 413
    let huge_body = format!("{{\"connections\":[],\"pad\":\"{}\"}}", "x".repeat(70 * 1024));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/diagnostics")
        .header(header::AUTHORIZATION, format!("Bearer {tok_a1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(huge_body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Rejected invalid domains (IPs, URLs, ports, paths, control chars)
    for bad_domain in [
        "",
        "1.2.3.4",
        "::1",
        "[::1]",
        "2130706433",
        "0x7f000001",
        "https://example.com",
        "example.com:443",
        "example.com/secret",
        "example.com?token=1",
        "user@example.com",
        "bad\ndomain.com",
        "-bad.example.com",
    ] {
        let (status, _) = send_json(
            &app,
            Method::POST,
            "/v1/diagnostics",
            Some(&tok_a1),
            Some(json!({
                "connections": [{
                    "id": Uuid::new_v4().to_string(),
                    "startedAt": 1700000000000i64,
                    "endedAt": 1700000001000i64,
                    "domain": bad_domain,
                    "uploaded": 1,
                    "downloaded": 1,
                    "route": ["DIRECT"]
                }]
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "domain {bad_domain:?} should be rejected"
        );
    }

    // Rejected invalid route labels (control chars, URL, credentials, raw IP)
    for bad_route in [
        vec!["".to_string()],
        vec!["line1\nline2".to_string()],
        vec!["https://proxy.example".to_string()],
        vec!["user:pass@proxy".to_string()],
        vec!["203.0.113.5".to_string()],
        vec!["203.0.113.5:443".to_string()],
    ] {
        let (status, _) = send_json(
            &app,
            Method::POST,
            "/v1/diagnostics",
            Some(&tok_a1),
            Some(json!({
                "connections": [{
                    "id": Uuid::new_v4().to_string(),
                    "startedAt": 1700000000000i64,
                    "endedAt": 1700000001000i64,
                    "domain": "example.com",
                    "uploaded": 1,
                    "downloaded": 1,
                    "route": bad_route
                }]
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "route {bad_route:?} should be rejected"
        );
    }

    // Invalid timestamps & invalid UUID -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/diagnostics",
        Some(&tok_a1),
        Some(json!({
            "connections": [{
                "id": "not-a-uuid",
                "startedAt": 1700000000000i64,
                "endedAt": 1700000001000i64,
                "domain": "example.com",
                "uploaded": 1,
                "downloaded": 1,
                "route": ["DIRECT"]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/v1/diagnostics",
        Some(&tok_a1),
        Some(json!({
            "connections": [{
                "id": Uuid::new_v4().to_string(),
                "startedAt": 1700000005000i64,
                "endedAt": 1700000001000i64,
                "domain": "example.com",
                "uploaded": 1,
                "downloaded": 1,
                "route": ["DIRECT"]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn diagnostics_seven_day_retention_prunes_expired_rows() {
    let (_dir, store, _signer, _app) = test_app();
    let pw = hash_password("pw-retention").unwrap();
    let user = store.create_user("ret@example.com", &pw).unwrap();

    let t0 = 1_700_000_000_000i64;
    let old_id = Uuid::new_v4().to_string();
    let fresh_id = Uuid::new_v4().to_string();

    store
        .record_diagnostics_at(
            user.id,
            "dev-ret",
            &[DiagnosticConnectionInput {
                sample_id: old_id.clone(),
                started_at_ms: t0,
                ended_at_ms: t0 + 1000,
                domain: "old.example.com".into(),
                uploaded_bytes: 10,
                downloaded_bytes: 20,
                route: vec!["DIRECT".into()],
                ..Default::default()
            }],
            t0,
        )
        .unwrap();

    // Still present at 6 days
    let at_6d = t0 + DIAGNOSTICS_RETENTION_MS - 86_400_000;
    let rows_6d = store
        .list_diagnostic_connections_at(Some("ret@example.com"), None, None, 10, at_6d)
        .unwrap();
    assert_eq!(rows_6d.len(), 1);
    assert_eq!(rows_6d[0].sample_id, old_id);

    // Insert a fresh record at t0 + 7d + 1000 -> old record is pruned on write
    let at_7d_plus = t0 + DIAGNOSTICS_RETENTION_MS + 1000;
    store
        .record_diagnostics_at(
            user.id,
            "dev-ret",
            &[DiagnosticConnectionInput {
                sample_id: fresh_id.clone(),
                started_at_ms: at_7d_plus - 500,
                ended_at_ms: at_7d_plus,
                domain: "fresh.example.com".into(),
                uploaded_bytes: 30,
                downloaded_bytes: 40,
                route: vec!["PROXY".into()],
                ..Default::default()
            }],
            at_7d_plus,
        )
        .unwrap();

    let rows_after = store
        .list_diagnostic_connections_at(Some("ret@example.com"), None, None, 10, at_7d_plus)
        .unwrap();
    assert_eq!(rows_after.len(), 1);
    assert_eq!(rows_after[0].sample_id, fresh_id);
    assert_eq!(rows_after[0].domain, "fresh.example.com");

    // Read-time pruning also expires fresh record after another 7d+1s
    let at_14d_plus = at_7d_plus + DIAGNOSTICS_RETENTION_MS + 1000;
    let rows_expired = store
        .list_diagnostic_connections_at(Some("ret@example.com"), None, None, 10, at_14d_plus)
        .unwrap();
    assert!(rows_expired.is_empty());
}



async fn send_json_with_lang(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    accept_lang: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(lang) = accept_lang {
        builder = builder.header(header::ACCEPT_LANGUAGE, lang);
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json_val)
}

#[tokio::test]
async fn client_api_errors_respect_accept_language_and_keep_payloads_intact() {
    let (_dir, store, signer, app) = test_app();
    let pw_hash = hash_password("s3cr3t-passphrase!").unwrap();
    store.create_user("alice@example.com", &pw_hash).unwrap();
    let dev = Uuid::new_v4().to_string();

    // Missing header -> default English
    let (st_def, body_def) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        None,
        Some(json!({"email": "alice@example.com", "password": "bad", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_def, StatusCode::UNAUTHORIZED);
    assert_eq!(body_def["error"], "invalid credentials");

    // Explicit en / higher-priority en -> English
    let (st_en, body_en) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some("en-US,en;q=0.9,zh-CN;q=0.8"),
        Some(json!({"email": "alice@example.com", "password": "bad", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_en, StatusCode::UNAUTHORIZED);
    assert_eq!(body_en["error"], "invalid credentials");

    // zh / zh-CN -> Simplified Chinese with same status code & JSON shape
    let (st_zh, body_zh) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some("zh-CN,zh;q=0.9,en;q=0.8"),
        Some(json!({"email": "alice@example.com", "password": "bad", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_zh, StatusCode::UNAUTHORIZED);
    assert_eq!(body_zh["error"], "邮箱或密码错误");

    // Store-level validation error (email) preserves English prefix and translates cleanly to zh
    let (st_bad_en, body_bad_en) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some("en"),
        Some(json!({"email": "not-an-email", "password": "x", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_bad_en, StatusCode::BAD_REQUEST);
    assert_eq!(body_bad_en["error"], "invalid input: email must contain '@'");

    let (st_bad_zh, body_bad_zh) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some("zh"),
        Some(json!({"email": "not-an-email", "password": "x", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_bad_zh, StatusCode::BAD_REQUEST);
    assert_eq!(body_bad_zh["error"], "邮箱地址必须包含 '@'");

    // Missing authorization header on /v1/config
    let (st_auth_zh, body_auth_zh) =
        send_json_with_lang(&app, Method::GET, "/v1/config", None, Some("zh"), None).await;
    assert_eq!(st_auth_zh, StatusCode::UNAUTHORIZED);
    assert_eq!(body_auth_zh["error"], "缺少认证请求头");

    // Valid login + missing profile 404
    let (st_ok, login_val) = send_json_with_lang(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some("zh"),
        Some(json!({"email": "alice@example.com", "password": "s3cr3t-passphrase!", "deviceId": dev})),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    let login: LoginResponse = serde_json::from_value(login_val).unwrap();
    assert_eq!(login.account, "alice@example.com");

    let (st_404_zh, body_404_zh) = send_json_with_lang(
        &app,
        Method::GET,
        "/v1/config",
        Some(&login.token),
        Some("zh"),
        None,
    )
    .await;
    assert_eq!(st_404_zh, StatusCode::NOT_FOUND);
    assert_eq!(body_404_zh["error"], "当前账号尚未配置档案");

    // Signed config YAML and signature are untouched regardless of Accept-Language
    let yaml = "proxies: []\nrules:\n  - MATCH,DIRECT\n";
    store.set_profile("alice@example.com", yaml).unwrap();
    let (st_cfg_zh, cfg_val_zh) = send_json_with_lang(
        &app,
        Method::GET,
        "/v1/config",
        Some(&login.token),
        Some("zh"),
        None,
    )
    .await;
    assert_eq!(st_cfg_zh, StatusCode::OK);
    let cfg: ConfigResponse = serde_json::from_value(cfg_val_zh).unwrap();
    assert_eq!(cfg.yaml, yaml);
    verify_config_signature(
        &signer.public_key_base64(),
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .unwrap();
}

#[tokio::test]
async fn public_service_endpoint_returns_only_public_key_without_auth_and_no_cache() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_in_dir(dir.path()).expect("open store");
    let (signer, _) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).expect("signer");
    let signer = Arc::new(signer);
    let expected_key = signer.public_key_base64();
    let admin_token = Arc::new(
        AdminTokenVerifier::from_token(
            "dingo-service-test-admin-token-0123456789abcdef0123456789abcdef",
        )
        .expect("valid admin token"),
    );

    // Check both without admin/public_url and with admin+public_url configured
    for app in [
        build_router(AppState::new(store.clone(), signer.clone(), 3600, None)),
        build_router(
            AppState::new(store.clone(), signer.clone(), 3600, Some(admin_token))
                .with_public_url(Some("https://vpn.example.com".to_string())),
        ),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/service")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json")));

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let raw_json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        let obj = raw_json.as_object().expect("JSON object");
        assert_eq!(
            obj.len(),
            1,
            "/v1/service must contain only publicKey, got: {raw_json}"
        );
        assert_eq!(
            obj.get("publicKey").and_then(Value::as_str),
            Some(expected_key.as_str())
        );

        let typed: ServiceResponse = serde_json::from_slice(&bytes).expect("ServiceResponse");
        assert_eq!(typed.public_key, expected_key);
        let decoded = STANDARD.decode(&typed.public_key).expect("standard base64");
        assert_eq!(decoded.len(), 32);

        // Non-GET methods are rejected
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/service")
            .body(Body::empty())
            .unwrap();
        let post_resp = app.clone().oneshot(post_req).await.expect("oneshot");
        assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // End-to-end compatibility: publicKey from /v1/service verifies /v1/config signature
    let pw_hash = hash_password("svc-compat-pw-123").unwrap();
    store.create_user("alice@example.com", &pw_hash).unwrap();
    let yaml = "mixed-port: 0\nmode: rule\nrules:\n  - MATCH,DIRECT\n";
    store.set_profile("alice@example.com", yaml).unwrap();

    let app = build_router(AppState::new(store.clone(), signer.clone(), 3600, None));
    let (svc_status, svc_body) = send_json(&app, Method::GET, "/v1/service", None, None).await;
    assert_eq!(svc_status, StatusCode::OK);
    let discovered_key = svc_body["publicKey"].as_str().unwrap().to_string();

    let dev = Uuid::new_v4().to_string();
    let (login_status, login_body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "svc-compat-pw-123",
            "deviceId": dev
        })),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK);
    let login: LoginResponse = serde_json::from_value(login_body).unwrap();

    let (cfg_status, cfg_body) =
        send_json(&app, Method::GET, "/v1/config", Some(&login.token), None).await;
    assert_eq!(cfg_status, StatusCode::OK);
    let cfg: ConfigResponse = serde_json::from_value(cfg_body).unwrap();
    verify_config_signature(
        &discovered_key,
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .expect("publicKey discovered from /v1/service must verify /v1/config signature");
}
