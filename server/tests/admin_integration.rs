use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

use dingo_server::admin::{embedded_admin_assets, embedded_admin_index_html};
use dingo_server::api::{build_router, AppState, ConfigResponse, LoginResponse};
use dingo_server::crypto::{
    hash_password, verify_config_signature, AdminTokenVerifier, ProfileSigner,
};
use dingo_server::store::{
    now_ms, DiagnosticConnectionInput, ReportInput, Store, DIAGNOSTICS_RETENTION_MS,
    SIGNING_KEY_FILENAME,
};

const TEST_ADMIN_TOKEN: &str = "dingo-test-admin-token-0123456789abcdef0123456789abcdef";

fn test_app_with_admin(
    admin_token: Option<&str>,
) -> (TempDir, Store, Arc<ProfileSigner>, axum::Router) {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_in_dir(dir.path()).expect("open store");
    let (signer, _) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).expect("signer");
    let signer = Arc::new(signer);
    let verifier = admin_token
        .map(|t| Arc::new(AdminTokenVerifier::from_token(t).expect("valid admin token")));
    let router = build_router(AppState::new(store.clone(), signer.clone(), 3600, verifier));
    (dir, store, signer, router)
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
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
    app.clone().oneshot(req).await.expect("oneshot")
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let resp = send_req(app, method, uri, bearer, body).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

fn valid_full_config_json() -> Value {
    json!({
        "nodes": [
            {
                "name": "entry-a",
                "type": "anytls",
                "server": "entry-a.example.com",
                "port": 443,
                "password": "000123456",
                "sni": "entry-a.example.com",
                "udp": true
            },
            {
                "name": "entry-b",
                "type": "hysteria2",
                "server": "entry-b.example.com",
                "port": 8443,
                "password": "hy2-secret-value",
                "sni": "entry-b.example.com",
                "udp": true,
                "skipCertVerify": true
            },
            {
                "name": "exit-socks",
                "type": "socks5",
                "server": "exit.example.com",
                "port": 1080,
                "username": "exituser",
                "password": "exitpassword",
                "udp": true,
                "dialerProxy": "entry-group"
            }
        ],
        "groups": [
            {
                "name": "entry-group",
                "type": "fallback",
                "proxies": ["entry-a", "entry-b"],
                "url": "https://probe.example.com/generate_204",
                "interval": 60
            },
            {
                "name": "fast-group",
                "type": "url-test",
                "proxies": ["entry-a", "entry-b"],
                "url": "https://probe.example.com/generate_204",
                "interval": 120
            },
            {
                "name": "lb-group",
                "type": "load-balance",
                "proxies": ["entry-group", "fast-group"],
                "url": "https://probe.example.com/generate_204",
                "interval": 180
            }
        ],
        "ruleSets": [
            {
                "name": "AI 服务",
                "behavior": "domain",
                "type": "inline",
                "payload": ["+.example.org", "api.example.net"]
            },
            {
                "name": "corp-ip",
                "behavior": "ipcidr",
                "type": "inline",
                "payload": ["192.0.2.0/24", "2001:db8::/32"]
            },
            {
                "name": "mixed-classic",
                "behavior": "classical",
                "type": "inline",
                "payload": ["DOMAIN-SUFFIX,svc.example.com", "IP-CIDR,198.51.100.0/24,no-resolve"]
            },
            {
                "name": "remote-list",
                "behavior": "domain",
                "type": "http",
                "url": "https://rules.example.com/list.txt",
                "interval": 86400,
                "format": "text"
            }
        ],
        "rules": [
            {"type": "DOMAIN", "value": "control.example.com", "target": "DIRECT"},
            {"type": "DOMAIN-SUFFIX", "value": "corp.example.com", "target": "exit-socks"},
            {"type": "DOMAIN-KEYWORD", "value": "internal", "target": "DIRECT"},
            {"type": "IP-CIDR", "value": "10.0.0.0/8", "target": "DIRECT", "noResolve": true},
            {"type": "IP-CIDR6", "value": "fd00::/8", "target": "REJECT", "noResolve": true},
            {"type": "GEOIP", "value": "CN", "target": "DIRECT", "noResolve": true},
            {"type": "RULE-SET", "value": "AI 服务", "target": "exit-socks"},
            {"type": "RULE-SET", "value": "remote-list", "target": "lb-group", "noResolve": true}
        ],
        "fallback": "DIRECT",
        "ipv6": true
    })
}

#[tokio::test]
async fn admin_disabled_when_token_absent_returns_404_and_preserves_client_api() {
    let (_dir, _store, _signer, app) = test_app_with_admin(None);

    for (method, path) in [
        (Method::GET, "/admin"),
        (Method::GET, "/admin/"),
        (Method::GET, "/admin/legacy"),
        (Method::GET, "/admin/legacy/"),
        (Method::GET, "/admin/assets/admin.js"),
        (Method::GET, "/admin/assets/admin.css"),
        (Method::GET, "/admin/assets/nested/chunk-AbCd1234.js"),
        (Method::GET, "/admin/editor.js"),
        (Method::GET, "/admin/api/service"),
        (Method::GET, "/admin/api/live"),
        (Method::GET, "/admin/api/users"),
        (Method::GET, "/admin/api/devices"),
        (Method::GET, "/admin/api/stats"),
        (Method::GET, "/admin/api/connections"),
        (Method::GET, "/admin/api/config"),
        (Method::POST, "/admin/api/config/preview"),
    ] {
        let resp = send_req(&app, method, path, Some(TEST_ADMIN_TOKEN), None).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "path {path} must be disabled (404) when DINGO_ADMIN_TOKEN is absent"
        );
    }

    let (status, body) = send_json(&app, Method::GET, "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn admin_web_assets_headers_csp_and_auth_isolation() {
    let (_dir, store, _signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    // Create a normal client user & session
    let pw_hash = hash_password("client-secret-pw").unwrap();
    store.create_user("alice@example.com", &pw_hash).unwrap();
    store
        .set_profile("alice@example.com", "mode: rule\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();
    let (_, login_body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({
            "email": "alice@example.com",
            "password": "client-secret-pw",
            "deviceId": "dev-client-1"
        })),
    )
    .await;
    let client_token = serde_json::from_value::<LoginResponse>(login_body)
        .unwrap()
        .token;

    // /admin redirects to /admin/
    let resp = send_req(&app, Method::GET, "/admin", None, None).await;
    assert!(resp.status().is_redirection());
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap().to_str().unwrap(),
        "/admin/"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
        "no-store"
    );
    assert!(resp.headers().get("access-control-allow-origin").is_none());

    // /admin/ serves the Vite bundle with strict external-script CSP & security headers
    let resp = send_req(&app, Method::GET, "/admin/", None, None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
        "no-store"
    );
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap().to_str().unwrap(),
        "nosniff"
    );
    assert_eq!(
        resp.headers().get(header::X_FRAME_OPTIONS).unwrap().to_str().unwrap(),
        "DENY"
    );
    assert_eq!(
        resp.headers().get(header::REFERRER_POLICY).unwrap().to_str().unwrap(),
        "no-referrer"
    );
    let csp = resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(csp.contains("style-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(resp.headers().get("access-control-allow-origin").is_none());
    let html_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html_text = std::str::from_utf8(&html_bytes).unwrap();
    assert_eq!(html_text, embedded_admin_index_html());
    assert!(html_text.contains("<!doctype html>") || html_text.contains("<!DOCTYPE html>"));
    assert!(html_text.contains("/admin/assets/"));

    // Legacy bookmarks (/admin/legacy and /admin/legacy/) redirect cleanly to /admin/
    for legacy_path in ["/admin/legacy", "/admin/legacy/"] {
        let resp = send_req(&app, Method::GET, legacy_path, None, None).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "redirect {legacy_path}");
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/admin/",
            "location for {legacy_path}"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_FRAME_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-referrer"
        );
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    // Legacy editor.js, missing assets, and path traversal attempts must return 404 with no-store
    for missing_path in [
        "/admin/editor.js",
        "/admin/assets/nonexistent-00000000.js",
        "/admin/assets/nested/missing-AbCd1234.js",
        "/admin/assets/%2e%2e/index.html",
        "/admin/nonexistent.txt",
    ] {
        let resp = send_req(&app, Method::GET, missing_path, None, None).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "missing path {missing_path} must return 404"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    // Every embedded Vite asset is served with its expected bytes, MIME type, cache policy, and security headers
    let embedded = embedded_admin_assets();
    assert!(
        embedded
            .iter()
            .any(|a| a.path.starts_with("assets/") && a.path.ends_with(".js")),
        "embedded assets must include at least one JS bundle under assets/"
    );
    assert!(
        embedded
            .iter()
            .any(|a| a.path.starts_with("assets/") && a.path.ends_with(".css")),
        "embedded assets must include at least one CSS bundle under assets/"
    );
    for asset in embedded {
        let url_path = format!("/admin/{}", asset.path);
        let resp = send_req(&app, Method::GET, &url_path, None, None).await;
        assert_eq!(resp.status(), StatusCode::OK, "asset {url_path}");
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            asset.content_type,
            "content-type for {url_path}"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "public, max-age=31536000, immutable",
            "cache-control for {url_path}"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_FRAME_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-referrer"
        );
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), asset.bytes, "body mismatch for {url_path}");
    }

    // Auth isolation:
    // 1. Missing token -> 401
    let (status, body) = send_json(&app, Method::GET, "/admin/api/users", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body["error"].is_string());

    // 2. Wrong token -> 401
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/admin/api/users",
        Some("wrong-admin-token-0123456789abcdef0123456789abcdef"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Client bearer token MUST NOT work on admin API -> 401
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/admin/api/users",
        Some(&client_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Admin token MUST NOT work on client API -> 401
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/v1/config",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Valid admin token works on admin API with no-store & no CORS
    let resp = send_req(&app, Method::GET, "/admin/api/users", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
        "no-store"
    );
    assert!(resp.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn admin_users_and_devices_lifecycle() {
    let (_dir, _store, _signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    // Create user via admin API
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "Alice@Example.COM", "password": "initial-password-1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    // Duplicate user -> 409
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "alice@example.com", "password": "another-password-2"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("already exists"));

    // Invalid email / empty password -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "not-an-email", "password": "valid-password"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "bob@example.com", "password": ""})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // List users: revision is 0 initially, password hash never leaked
    let (status, body) = send_json(&app, Method::GET, "/admin/api/users", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    let users = body["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["email"], "alice@example.com");
    assert_eq!(users[0]["disabled"], false);
    assert_eq!(users[0]["revision"], 0);
    assert!(users[0]["createdAt"].as_i64().unwrap() > 0);
    assert!(users[0].get("passwordHash").is_none());

    // Login on two devices, plus re-login on device 1 to verify deduplication
    let (_, b1) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "initial-password-1", "deviceId": "mac-1"})),
    )
    .await;
    let _old_tok1 = serde_json::from_value::<LoginResponse>(b1).unwrap().token;

    let (_, b1b) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "initial-password-1", "deviceId": "mac-1"})),
    )
    .await;
    let tok1 = serde_json::from_value::<LoginResponse>(b1b).unwrap().token;

    let (_, b2) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "initial-password-1", "deviceId": "mac-2"})),
    )
    .await;
    let tok2 = serde_json::from_value::<LoginResponse>(b2).unwrap().token;

    // GET /devices returns exactly 2 deduplicated devices (not 3 sessions), no tokens leaked
    let (status, body) = send_json(
        &app,
        Method::GET,
        "/admin/api/devices?email=alice@example.com",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let raw_str = body.to_string();
    assert!(!raw_str.contains(&tok1));
    assert!(!raw_str.contains(&tok2));
    let devs = body["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 2);
    assert!(devs.iter().all(|d| d["revoked"] == false && d["lastSeenAt"].as_i64().unwrap() > 0));

    // Revoke mac-1 only
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/admin/api/devices/revoke",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "alice@example.com", "deviceId": "mac-1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    // mac-1 token is immediately unauthorized (401); mac-2 still authenticated (404 no profile yet, not 401)
    let (s1, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok1), None).await;
    assert_eq!(s1, StatusCode::UNAUTHORIZED);
    let (s2, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok2), None).await;
    assert_eq!(s2, StatusCode::NOT_FOUND);

    // GET /devices (unfiltered) reflects revoked status
    let (status, body) = send_json(&app, Method::GET, "/admin/api/devices", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    let devs = body["devices"].as_array().unwrap();
    let d1 = devs.iter().find(|d| d["deviceId"] == "mac-1").unwrap();
    let d2 = devs.iter().find(|d| d["deviceId"] == "mac-2").unwrap();
    assert_eq!(d1["revoked"], true);
    assert_eq!(d2["revoked"], false);

    // Disable user revokes remaining device mac-2 and blocks login
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/admin/api/users/update",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "alice@example.com", "disabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    let (s2_after, _) = send_json(&app, Method::GET, "/v1/config", Some(&tok2), None).await;
    assert_eq!(s2_after, StatusCode::UNAUTHORIZED);

    // Re-enable and reset password simultaneously
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/users/update",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({
            "email": "alice@example.com",
            "disabled": false,
            "password": "new-rotated-password-99"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Old password rejected, new password accepted
    let (s_old, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "initial-password-1", "deviceId": "mac-2"})),
    )
    .await;
    assert_eq!(s_old, StatusCode::UNAUTHORIZED);

    let (s_new, _) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "new-rotated-password-99", "deviceId": "mac-2"})),
    )
    .await;
    assert_eq!(s_new, StatusCode::OK);

    // Update with neither disabled nor password -> 400; unknown user -> 404
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/users/update",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "alice@example.com"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/users/update",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"email": "nobody@example.com", "disabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_stats_and_connections_filtering_bucketing_and_pagination() {
    let (_dir, store, _signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    let pw = hash_password("stats-pw-1234").unwrap();
    let alice = store.create_user("alice@example.com", &pw).unwrap();
    let bob = store.create_user("bob@example.com", &pw).unwrap();

    // Anchor buckets to `recent_ended` so recent reports never straddle a minute boundary.
    let now = now_ms();
    let bucket: i64 = 60_000;
    let recent_ended = now - 2_000;
    let b2 = (recent_ended / bucket) * bucket;
    let b1 = b2 - bucket;
    let b0 = b1 - bucket;

    // Seed reports across buckets, users, and devices
    // Report 1: alice/dev-a1 in b0 (old -> NOT active in last 60s)
    store
        .record_report_at(
            &ReportInput {
                report_id: Uuid::new_v4().to_string(),
                user_id: alice.id,
                device_id: "dev-a1".into(),
                revision: 1,
                started_at_ms: b0,
                ended_at_ms: b0 + 10_000,
                uploaded_bytes: 100,
                downloaded_bytes: 400,
            },
            b0 + 10_000,
        )
        .unwrap();

    // Report 2: alice/dev-a2 in b2 (recent -> active in last 60s)
    store
        .record_report_at(
            &ReportInput {
                report_id: Uuid::new_v4().to_string(),
                user_id: alice.id,
                device_id: "dev-a2".into(),
                revision: 1,
                started_at_ms: recent_ended - 5_000,
                ended_at_ms: recent_ended,
                uploaded_bytes: 300,
                downloaded_bytes: 700,
            },
            now - 1_000,
        )
        .unwrap();

    // Report 3: bob/dev-b1 at exact boundary b1 (inclusive from=b1, exclusive to=b1)
    store
        .record_report_at(
            &ReportInput {
                report_id: Uuid::new_v4().to_string(),
                user_id: bob.id,
                device_id: "dev-b1".into(),
                revision: 1,
                started_at_ms: b1 - 5_000,
                ended_at_ms: b1,
                uploaded_bytes: 500,
                downloaded_bytes: 1500,
            },
            b1,
        )
        .unwrap();

    // Report 4: bob/dev-b1 also active within last 60s (same bucket b2)
    store
        .record_report_at(
            &ReportInput {
                report_id: Uuid::new_v4().to_string(),
                user_id: bob.id,
                device_id: "dev-b1".into(),
                revision: 1,
                started_at_ms: recent_ended - 4_000,
                ended_at_ms: recent_ended,
                uploaded_bytes: 50,
                downloaded_bytes: 150,
            },
            now - 1_000,
        )
        .unwrap();

    // Seed diagnostics (fresh + one expired >7d that should be pruned)
    store
        .record_diagnostics_at(
            alice.id,
            "dev-a1",
            &[DiagnosticConnectionInput {
                sample_id: Uuid::new_v4().to_string(),
                started_at_ms: now - DIAGNOSTICS_RETENTION_MS - 10_000,
                ended_at_ms: now - DIAGNOSTICS_RETENTION_MS - 5_000,
                domain: "expired.example.com".into(),
                uploaded_bytes: 9999,
                downloaded_bytes: 9999,
                route: vec!["OLD".into()],
                ..Default::default()
            }],
            now - DIAGNOSTICS_RETENTION_MS - 5_000,
        )
        .unwrap();

    store
        .record_diagnostics_at(
            alice.id,
            "dev-a2",
            &[
                DiagnosticConnectionInput {
                    sample_id: Uuid::new_v4().to_string(),
                    started_at_ms: b0 + 1_000,
                    ended_at_ms: b0 + 2_000,
                    domain: "api.example.com".into(),
                    uploaded_bytes: 100,
                    downloaded_bytes: 900,
                    route: vec!["HK-01".into(), "EXIT".into()],
                    ..Default::default()
                },
                DiagnosticConnectionInput {
                    sample_id: Uuid::new_v4().to_string(),
                    started_at_ms: b1 + 1_000,
                    ended_at_ms: b1 + 2_000,
                    domain: "cdn.example.com".into(),
                    uploaded_bytes: 200,
                    downloaded_bytes: 300,
                    route: vec!["HK-01".into(), "EXIT".into()],
                    ..Default::default()
                },
            ],
            now - 1_000,
        )
        .unwrap();

    store
        .record_diagnostics_at(
            bob.id,
            "dev-b1",
            &[DiagnosticConnectionInput {
                sample_id: Uuid::new_v4().to_string(),
                started_at_ms: recent_ended - 2_000,
                ended_at_ms: recent_ended,
                domain: "docs.other.org".into(),
                uploaded_bytes: 50,
                downloaded_bytes: 150,
                route: vec!["DIRECT".into()],
                ..Default::default()
            }],
            now - 1_000,
        )
        .unwrap();

    // 1. Full window stats
    let (status, stats) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/stats?from={b0}&to={}&bucket={bucket}", now + 1),
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["uploaded"], 950);
    assert_eq!(stats["downloaded"], 2750);
    assert_eq!(stats["reports"], 4);
    // dev-a2 and dev-b1 reported within last 60s (dev-a1 was 2 mins ago)
    assert_eq!(stats["activeDevices"], 2);

    let series = stats["series"].as_array().unwrap();
    assert_eq!(series.len(), 3);
    assert_eq!(series[0]["at"], b0);
    assert_eq!(series[0]["uploaded"], 100);
    assert_eq!(series[1]["at"], b1);
    assert_eq!(series[1]["uploaded"], 500);
    assert_eq!(series[2]["at"], b2);
    assert_eq!(series[2]["uploaded"], 350);
    assert_eq!(series[2]["downloaded"], 850);

    let top_users = stats["topUsers"].as_array().unwrap();
    assert_eq!(top_users.len(), 2);
    assert_eq!(top_users[0]["email"], "bob@example.com"); // 2200 > 1500
    assert_eq!(top_users[1]["email"], "alice@example.com");

    let top_routes = stats["topRoutes"].as_array().unwrap();
    assert_eq!(top_routes.len(), 2);
    assert_eq!(top_routes[0]["route"], "HK-01 → EXIT");
    assert_eq!(top_routes[0]["count"], 2);
    assert_eq!(top_routes[0]["uploaded"], 300);
    assert_eq!(top_routes[0]["downloaded"], 1200);
    assert_eq!(top_routes[1]["route"], "DIRECT");

    let top_domains = stats["topDomains"].as_array().unwrap();
    assert_eq!(top_domains.len(), 3);
    assert_eq!(top_domains[0]["domain"], "api.example.com");
    assert_eq!(top_domains[0]["count"], 1);

    // 2. Half-open interval [b0, b1): includes b0+10s, EXCLUDES exact boundary b1!
    let (status, half) = send_json(
        &app,
        Method::GET,
        &format!("/admin/api/stats?from={b0}&to={b1}&bucket={bucket}"),
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(half["reports"], 1);
    assert_eq!(half["uploaded"], 100);
    assert_eq!(half["downloaded"], 400);
    // activeDevices is unaffected by [from, to) window
    assert_eq!(half["activeDevices"], 2);

    // 3. Filter stats by email
    let (status, alice_stats) = send_json(
        &app,
        Method::GET,
        &format!(
            "/admin/api/stats?from={b0}&to={}&bucket={bucket}&email=alice@example.com",
            now + 1
        ),
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alice_stats["reports"], 2);
    assert_eq!(alice_stats["activeDevices"], 1);

    // Invalid bucket=0 or from>to -> 400
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/admin/api/stats?bucket=0",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/admin/api/stats?from=5000&to=4000&bucket=1000",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. Connections: newest first, pagination, partial case-insensitive domain & route search
    let (status, page1) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?limit=2&offset=0",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["total"], 3); // expired row pruned
    let c1 = page1["connections"].as_array().unwrap();
    assert_eq!(c1.len(), 2);
    assert_eq!(c1[0]["domain"], "docs.other.org"); // newest
    assert_eq!(c1[1]["domain"], "cdn.example.com");

    let (status, page2) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?limit=2&offset=2",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["total"], 3);
    assert_eq!(page2["connections"].as_array().unwrap().len(), 1);
    assert_eq!(page2["connections"][0]["domain"], "api.example.com");

    // Partial case-insensitive domain filter
    let (status, dom_res) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?domain=EXAMPLE.COM",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dom_res["total"], 2);

    // Literal '%' in domain search must NOT act as SQL wildcard matching everything
    let (status, pct_res) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?domain=%25",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pct_res["total"], 0);

    // Partial case-insensitive route search: single hop AND formatted topRoutes arrow string
    let (status, r_res) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?route=hk-01",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r_res["total"], 2);

    let (status, r_arrow) = send_json(
        &app,
        Method::GET,
        "/admin/api/connections?route=HK-01%20%E2%86%92%20EXIT",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r_arrow["total"], 2);
}

#[tokio::test]
async fn admin_config_draft_optimistic_lock_preview_and_atomic_publish() {
    let (_dir, store, signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    let pw = hash_password("cfg-user-pw").unwrap();
    store.create_user("alice@example.com", &pw).unwrap();
    store.create_user("bob@example.com", &pw).unwrap();
    store.create_user("carol@example.com", &pw).unwrap();

    // Seed an existing CLI profile for carol and bob to ensure untouched/bumped properly
    store
        .set_profile("carol@example.com", "mode: rule\n# carol-cli\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();
    store
        .set_profile("bob@example.com", "mode: rule\n# bob-v1\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();

    // 1. Initial GET /config -> version 0, empty arrays, fallback DIRECT, ipv6 false
    let (status, initial) = send_json(&app, Method::GET, "/admin/api/config", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["version"], 0);
    assert_eq!(initial["config"]["nodes"], json!([]));
    assert_eq!(initial["config"]["groups"], json!([]));
    assert_eq!(initial["config"]["ruleSets"], json!([]));
    assert_eq!(initial["config"]["rules"], json!([]));
    assert_eq!(initial["config"]["fallback"], "DIRECT");
    assert_eq!(initial["config"]["ipv6"], false);

    // Publish version 0 before anything saved -> 400
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 0, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. PUT /config allows incomplete WIP draft -> increments version 0 -> 1
    let incomplete_cfg = json!({
        "nodes": [{"name": "wip-node", "type": "anytls", "server": "", "port": 0}],
        "groups": [],
        "ruleSets": [],
        "rules": [],
        "fallback": "DIRECT",
        "ipv6": false
    });
    let (status, saved1) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 0, "config": incomplete_cfg})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved1["version"], 1);

    // Optimistic lock: stale version 0 rejected with 409 Conflict
    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 0, "config": valid_full_config_json()})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("version"));

    // Publishing incomplete saved version 1 -> 400 Bad Request, zero profiles touched
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(store.get_profile_by_email("alice@example.com").unwrap().is_none());

    // 3. POST /config/preview validates & renders without mutating saved version (stays 1)
    let (status, prev) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"config": valid_full_config_json()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let preview_yaml = prev["yaml"].as_str().unwrap().to_string();
    assert!(preview_yaml.contains("mode: rule\nipv6: true\n"));
    assert!(preview_yaml.contains("enhanced-mode: fake-ip"));
    assert!(!preview_yaml.contains("strict:"));
    assert!(preview_yaml.contains("dialer-proxy: entry-group"));
    assert!(preview_yaml.contains("MATCH,DIRECT"));

    let (_, still_v1) = send_json(&app, Method::GET, "/admin/api/config", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(still_v1["version"], 1);

    // Preview rejects invalid configs: cyclic, dangling, bad protocol, select group, dialerProxy on anytls
    let bad_configs = vec![
        // Missing password on anytls
        json!({
            "nodes": [{"name": "n1", "type": "anytls", "server": "a.example.com", "port": 443}],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT", "ipv6": false
        }),
        // Dialer-proxy on anytls
        json!({
            "nodes": [
                {"name": "n1", "type": "socks5", "server": "a.example.com", "port": 1080},
                {"name": "n2", "type": "anytls", "server": "b.example.com", "port": 443, "password": "pw", "dialerProxy": "n1"}
            ],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT", "ipv6": false
        }),
        // Cross group + dialerProxy cycle
        json!({
            "nodes": [{"name": "exit", "type": "socks5", "server": "a.example.com", "port": 1080, "dialerProxy": "entry"}],
            "groups": [{"name": "entry", "type": "fallback", "proxies": ["exit"], "url": "https://p.example.com/204", "interval": 60}],
            "ruleSets": [], "rules": [], "fallback": "DIRECT", "ipv6": false
        }),
        // Disallowed managed select group
        json!({
            "nodes": [{"name": "n1", "type": "socks5", "server": "a.example.com", "port": 1080}],
            "groups": [{"name": "g1", "type": "select", "proxies": ["n1"], "url": "https://p.example.com/204", "interval": 60}],
            "ruleSets": [], "rules": [], "fallback": "DIRECT", "ipv6": false
        }),
        // Dangling rule target
        json!({
            "nodes": [], "groups": [], "ruleSets": [],
            "rules": [{"type": "DOMAIN", "value": "example.com", "target": "ghost"}],
            "fallback": "DIRECT", "ipv6": false
        }),
        // Dangling RULE-SET
        json!({
            "nodes": [], "groups": [], "ruleSets": [],
            "rules": [{"type": "RULE-SET", "value": "missing-set", "target": "DIRECT"}],
            "fallback": "DIRECT", "ipv6": false
        }),
        // Dangling fallback
        json!({
            "nodes": [], "groups": [], "ruleSets": [], "rules": [],
            "fallback": "missing-fallback", "ipv6": false
        }),
    ];
    for (idx, bad) in bad_configs.into_iter().enumerate() {
        let (st, err_body) = send_json(
            &app,
            Method::POST,
            "/admin/api/config/preview",
            Some(TEST_ADMIN_TOKEN),
            Some(json!({"config": bad})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "bad config #{idx} must be rejected with 400"
        );
        assert!(err_body["error"].as_str().is_some_and(|s| !s.is_empty()));
    }

    // 4. Save valid config -> version 2
    let (status, saved2) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "config": valid_full_config_json()})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved2["version"], 2);

    // 5. Publish stale version 1 -> 409 Conflict
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 6. Transactional atomicity: if one email is missing, NOBODY gets updated!
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({
            "version": 2,
            "emails": ["alice@example.com", "bob@example.com", "ghost@example.com"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(store.get_profile_by_email("alice@example.com").unwrap().is_none());
    assert_eq!(
        store.get_profile_by_email("bob@example.com").unwrap().unwrap().revision,
        1
    );

    // 7. Atomic publish to alice + bob (with duplicate email deduplicated)
    let (status, pub_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({
            "version": 2,
            "emails": ["alice@example.com", "BOB@example.com", "alice@example.com"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_resp["published"], 2);

    // Verify revisions: alice=1, bob=2 (bumped from CLI v1), carol=1 (untouched CLI profile)
    let p_alice = store.get_profile_by_email("alice@example.com").unwrap().unwrap();
    let p_bob = store.get_profile_by_email("bob@example.com").unwrap().unwrap();
    let p_carol = store.get_profile_by_email("carol@example.com").unwrap().unwrap();
    assert_eq!(p_alice.revision, 1);
    assert_eq!(p_alice.yaml, preview_yaml);
    assert_eq!(p_bob.revision, 2);
    assert_eq!(p_bob.yaml, preview_yaml);
    assert_eq!(p_carol.revision, 1);
    assert!(p_carol.yaml.contains("# carol-cli"));

    // 8. Client /v1/login + /v1/config receives Ed25519-signed published YAML
    let (_, login_body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "bob@example.com", "password": "cfg-user-pw", "deviceId": "bob-mac"})),
    )
    .await;
    let bob_tok = serde_json::from_value::<LoginResponse>(login_body).unwrap().token;

    let (status, cfg_body) = send_json(&app, Method::GET, "/v1/config", Some(&bob_tok), None).await;
    assert_eq!(status, StatusCode::OK);
    let cfg: ConfigResponse = serde_json::from_value(cfg_body).unwrap();
    assert_eq!(cfg.revision, 2);
    assert_eq!(cfg.yaml, preview_yaml);
    verify_config_signature(
        &signer.public_key_base64(),
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .expect("published config must verify with Ed25519 public key");
}

struct AdminServerGuard {
    child: Child,
    base_url: String,
    startup_lines: Vec<String>,
}

impl AdminServerGuard {
    fn spawn(data_dir: &Path, admin_token: Option<&str>) -> Self {
        let bin = env!("CARGO_BIN_EXE_dingo-server");
        let mut cmd = Command::new(bin);
        cmd.current_dir(data_dir.parent().expect("temporary test directory"))
            .arg("--data-dir")
            .arg(data_dir)
            .arg("serve")
            .arg("--bind")
            .arg("127.0.0.1:0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.env_remove("DINGO_ADMIN_TOKEN");
        if let Some(tok) = admin_token {
            cmd.env("DINGO_ADMIN_TOKEN", tok);
        }

        let mut child = cmd.spawn().expect("spawn dingo-server");
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut startup_lines = Vec::new();
        let mut base_url = None;
        for _ in 0..10 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read stdout");
            if n == 0 {
                break;
            }
            let trimmed = line.trim().to_string();
            if let Some(rest) = trimmed.strip_prefix("dingo-server listening on ") {
                base_url = Some(rest.to_string());
            }
            startup_lines.push(trimmed);
            if base_url.is_some()
                && (admin_token.is_none() && startup_lines.len() >= 3
                    || admin_token.is_some() && startup_lines.len() >= 4)
            {
                break;
            }
        }
        let base_url = base_url.expect("server did not print listening URL");
        Self {
            child,
            base_url,
            startup_lines,
        }
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for AdminServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn cli_serve_admin_token_validation_secret_hygiene_and_restart_persistence() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("state");
    let bin = env!("CARGO_BIN_EXE_dingo-server");

    // 1. Weak (<32 bytes), empty, or whitespace DINGO_ADMIN_TOKEN must fail fast & never leak token
    for bad_token in ["", "too-short-secret-token", "has whitespace 0123456789abcdef0123456789"] {
        let out = Command::new(bin)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("serve")
            .arg("--bind")
            .arg("127.0.0.1:0")
            .env("DINGO_ADMIN_TOKEN", bad_token)
            .output()
            .expect("run serve with bad admin token");
        assert!(
            !out.status.success(),
            "serve must reject weak/invalid DINGO_ADMIN_TOKEN={bad_token:?}"
        );
        if !bad_token.is_empty() {
            assert!(!String::from_utf8_lossy(&out.stdout).contains(bad_token));
            assert!(!String::from_utf8_lossy(&out.stderr).contains(bad_token));
        }
    }

    // 2. Absent DINGO_ADMIN_TOKEN disables /admin* (404) while /healthz works
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    {
        let srv = AdminServerGuard::spawn(&data_dir, None);
        assert_eq!(
            client.get(format!("{}/healthz", srv.base_url)).send().await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            client.get(format!("{}/admin/", srv.base_url)).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client.get(format!("{}/admin/api/users", srv.base_url)).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        srv.stop();
    }

    // 3. Valid >=32-byte DINGO_ADMIN_TOKEN enables admin web + API, never prints token, persists draft across restart
    let srv1 = AdminServerGuard::spawn(&data_dir, Some(TEST_ADMIN_TOKEN));
    for line in &srv1.startup_lines {
        assert!(!line.contains(TEST_ADMIN_TOKEN), "startup log leaked admin token");
    }

    let html_resp = client
        .get(format!("{}/admin/", srv1.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert!(html_resp.headers().get("content-security-policy").is_some());
    assert_eq!(
        html_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let live_html = html_resp.text().await.unwrap();
    assert_eq!(live_html, embedded_admin_index_html());

    // Live binary (running from temp data_dir, independent of repo files) serves embedded assets,
    // redirects legacy paths, and returns 404 for removed /admin/editor.js.
    for legacy_path in ["/admin/legacy", "/admin/legacy/"] {
        let legacy_resp = client
            .get(format!("{}{legacy_path}", srv1.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(legacy_resp.status(), StatusCode::FOUND);
        assert_eq!(
            legacy_resp.headers().get(header::LOCATION).unwrap(),
            "/admin/"
        );
    }
    assert_eq!(
        client
            .get(format!("{}/admin/editor.js", srv1.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    for asset in embedded_admin_assets() {
        let asset_resp = client
            .get(format!("{}/admin/{}", srv1.base_url, asset.path))
            .send()
            .await
            .unwrap();
        assert_eq!(
            asset_resp.status(),
            StatusCode::OK,
            "live asset {}",
            asset.path
        );
        assert_eq!(
            asset_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            asset.content_type
        );
        let body = asset_resp.bytes().await.unwrap();
        assert_eq!(body.as_ref(), asset.bytes);
    }

    // Save draft version 1 over live HTTP
    let save_resp: Value = client
        .put(format!("{}/admin/api/config", srv1.base_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&json!({"version": 0, "config": valid_full_config_json()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(save_resp["version"], 1);
    srv1.stop();

    // Restart server on same data_dir and verify draft version 1 persisted
    let srv2 = AdminServerGuard::spawn(&data_dir, Some(TEST_ADMIN_TOKEN));
    let get_resp: Value = client
        .get(format!("{}/admin/api/config", srv2.base_url))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_resp["version"], 1);
    assert_eq!(get_resp["config"]["nodes"].as_array().unwrap().len(), 3);
    srv2.stop();
}

async fn send_json_lang(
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
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn admin_api_localizes_errors_with_parameter_interpolation_and_preserves_identifiers() {
    let (_dir, _store, _signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    // 1. Auth error in zh vs default en
    let (st, body) = send_json_lang(
        &app,
        Method::GET,
        "/admin/api/users",
        Some("wrong-token"),
        Some("zh"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "未授权");

    // 2. Duplicate user and user not found preserve exact email address
    let (st, _) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"email": "bob@example.com", "password": "secret-password-123"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st_dup_en, dup_en) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some("en"),
        Some(json!({"email": "bob@example.com", "password": "secret-password-123"})),
    )
    .await;
    assert_eq!(st_dup_en, StatusCode::CONFLICT);
    assert_eq!(dup_en["error"], "user already exists: bob@example.com");

    let (st_dup_zh, dup_zh) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/users",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"email": "bob@example.com", "password": "secret-password-123"})),
    )
    .await;
    assert_eq!(st_dup_zh, StatusCode::CONFLICT);
    assert_eq!(dup_zh["error"], "用户已存在：bob@example.com");

    let (st_nf_zh, nf_zh) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/users/update",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"email": "missing@example.com", "disabled": true})),
    )
    .await;
    assert_eq!(st_nf_zh, StatusCode::NOT_FOUND);
    assert_eq!(nf_zh["error"], "未找到用户：missing@example.com");

    // 3. Config compiler errors preserve node names (even English error-like phrases), protocol keys, and domains.
    let bad_cfg = json!({
        "nodes": [
            {
                "name": "must be in",
                "type": "anytls",
                "server": "edge.example.com",
                "port": 443,
                "password": ""
            }
        ],
        "groups": [],
        "ruleSets": [],
        "rules": [],
        "fallback": "DIRECT"
    });
    let (st_prev_en, prev_en) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        None,
        Some(json!({"config": bad_cfg})),
    )
    .await;
    assert_eq!(st_prev_en, StatusCode::BAD_REQUEST);
    assert_eq!(
        prev_en["error"],
        "node 'must be in': anytls requires a non-empty password"
    );

    let (st_prev_zh, prev_zh) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"config": bad_cfg})),
    )
    .await;
    assert_eq!(st_prev_zh, StatusCode::BAD_REQUEST);
    assert_eq!(
        prev_zh["error"],
        "节点 'must be in'：anytls 需要填写非空密码"
    );

    // 4. Nested hostname context + unsupported node type preserve protocol keys & domain
    let bad_sni_cfg = json!({
        "nodes": [
            {
                "name": "jp-node",
                "type": "anytls",
                "server": "jp.example.com",
                "port": 443,
                "password": "pw",
                "sni": "-bad.example.com"
            }
        ],
        "groups": [],
        "ruleSets": [],
        "rules": [],
        "fallback": "DIRECT"
    });
    let (st_sni_en, sni_en) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some("en"),
        Some(json!({"config": bad_sni_cfg})),
    )
    .await;
    assert_eq!(st_sni_en, StatusCode::BAD_REQUEST);
    assert_eq!(
        sni_en["error"],
        "node 'jp-node': sni '-bad.example.com' label cannot start or end with '-'"
    );
    let (st_sni_zh, sni_zh) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"config": bad_sni_cfg})),
    )
    .await;
    assert_eq!(st_sni_zh, StatusCode::BAD_REQUEST);
    assert_eq!(
        sni_zh["error"],
        "节点 'jp-node' 的 sni '-bad.example.com' 的标签不能以 '-' 开头或结尾"
    );

    // 5. Saving valid draft, then triggering version conflict and publish-time compile error in zh
    let (st_save, _) = send_json_lang(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"version": 0, "config": bad_cfg})),
    )
    .await;
    assert_eq!(st_save, StatusCode::OK);

    let (st_conf_zh, conf_zh) = send_json_lang(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"version": 0, "config": bad_cfg})),
    )
    .await;
    assert_eq!(st_conf_zh, StatusCode::CONFLICT);
    assert_eq!(conf_zh["error"], "配置版本冲突：当前版本为 1");

    let (st_pub_zh, pub_zh) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"version": 1, "emails": ["bob@example.com"]})),
    )
    .await;
    assert_eq!(st_pub_zh, StatusCode::BAD_REQUEST);
    assert_eq!(pub_zh["error"], "节点 'must be in'：anytls 需要填写非空密码");

    // 6. Malformed JSON in zh returns localized error without echoing payload secrets
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/users")
        .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT_LANGUAGE, "zh")
        .body(Body::from(r#"{"email":"a@b.com","password":"TOP-SECRET-VALUE""#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(val["error"], "请求体 JSON 语法无效");
    assert!(!val["error"].as_str().unwrap().contains("TOP-SECRET-VALUE"));
}

#[tokio::test]
async fn admin_config_mrs_rule_sets_lifecycle_i18n_and_legacy_data() {
    let (_dir, store, signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    let pw = hash_password("mrs-user-pw").unwrap();
    store.create_user("alice@example.com", &pw).unwrap();

    // 1. Save a config mixing valid mrs (domain/ipcidr) and legacy http formats (omitted/yaml/text).
    let valid_cfg = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [
            {
                "name": "legacy-omitted",
                "behavior": "classical",
                "type": "http",
                "url": "https://rules.example.com/legacy.yaml",
                "interval": 3600
            },
            {
                "name": "legacy-yaml",
                "behavior": "classical",
                "type": "http",
                "url": "https://rules.example.com/classic.yaml",
                "interval": 3600,
                "format": "yaml"
            },
            {
                "name": "legacy-text",
                "behavior": "domain",
                "type": "http",
                "url": "https://rules.example.com/domains.txt",
                "interval": 3600,
                "format": "text"
            },
            {
                "name": "cn-domain",
                "behavior": "domain",
                "type": "http",
                "url": "https://rules.example.com/cn-domain.mrs",
                "interval": 86400,
                "format": "mrs"
            },
            {
                "name": "cn-ip",
                "behavior": "ipcidr",
                "type": "http",
                "url": "https://rules.example.com/cn-ip.mrs",
                "format": "mrs"
            }
        ],
        "rules": [
            {"type": "RULE-SET", "value": "cn-domain", "target": "DIRECT"},
            {"type": "RULE-SET", "value": "cn-ip", "target": "DIRECT", "noResolve": true},
            {"type": "RULE-SET", "value": "legacy-omitted", "target": "DIRECT"}
        ],
        "fallback": "DIRECT",
        "ipv6": false
    });

    let (st_put, saved) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 0, "config": valid_cfg})),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK);
    assert_eq!(saved["version"], 1);
    assert!(saved["config"]["ruleSets"][0].get("format").is_none());
    assert_eq!(saved["config"]["ruleSets"][3]["format"], "mrs");
    assert_eq!(saved["config"]["ruleSets"][4]["format"], "mrs");

    // GET preserves mrs and does not fabricate format on omitted legacy entries.
    let (st_get, fetched) = send_json(
        &app,
        Method::GET,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(fetched["version"], 1);
    assert!(fetched["config"]["ruleSets"][0].get("format").is_none());
    assert_eq!(fetched["config"]["ruleSets"][3]["format"], "mrs");
    assert_eq!(fetched["config"]["ruleSets"][4]["format"], "mrs");

    // Preview renders expected rule-providers YAML.
    let (st_prev, prev) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"config": valid_cfg})),
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);
    let preview_yaml = prev["yaml"].as_str().unwrap().to_string();
    assert!(preview_yaml.contains(
        "  legacy-omitted:\n    type: http\n    behavior: classical\n    url: \"https://rules.example.com/legacy.yaml\"\n    interval: 3600\n"
    ));
    assert!(preview_yaml.contains(
        "  cn-domain:\n    type: http\n    behavior: domain\n    format: mrs\n    url: \"https://rules.example.com/cn-domain.mrs\"\n    interval: 86400\n"
    ));
    assert!(preview_yaml.contains(
        "  cn-ip:\n    type: http\n    behavior: ipcidr\n    format: mrs\n    url: \"https://rules.example.com/cn-ip.mrs\"\n"
    ));

    // Publish and verify signed client /v1/config matches preview byte-for-byte.
    let (st_pub, pub_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_pub, StatusCode::OK);
    assert_eq!(pub_resp["published"], 1);

    let (_, login_body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "mrs-user-pw", "deviceId": "alice-mac"})),
    )
    .await;
    let alice_tok = serde_json::from_value::<LoginResponse>(login_body).unwrap().token;
    let (st_cfg, cfg_body) = send_json(&app, Method::GET, "/v1/config", Some(&alice_tok), None).await;
    assert_eq!(st_cfg, StatusCode::OK);
    let cfg: ConfigResponse = serde_json::from_value(cfg_body).unwrap();
    assert_eq!(cfg.revision, 1);
    assert_eq!(cfg.yaml, preview_yaml);
    verify_config_signature(
        &signer.public_key_base64(),
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .expect("published mrs config signature must verify");

    // 2. Reject invalid combinations on PUT and preview with localized EN/ZH errors.
    let bad_mrs_classical = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [{
            "name": "bad-classic",
            "behavior": "classical",
            "type": "http",
            "url": "https://rules.example.com/classic.mrs",
            "interval": 3600,
            "format": "mrs"
        }],
        "rules": [],
        "fallback": "DIRECT"
    });
    for (lang, expected) in [
        ("en", "ruleSets[0].format 'mrs' does not support behavior 'classical' (expected domain or ipcidr)"),
        ("zh", "ruleSets[0].format 'mrs' 不支持行为 'classical'（仅支持 domain 或 ipcidr）"),
    ] {
        let (st, body) = send_json_lang(
            &app,
            Method::PUT,
            "/admin/api/config",
            Some(TEST_ADMIN_TOKEN),
            Some(lang),
            Some(json!({"version": 1, "config": bad_mrs_classical})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], expected);

        let (st_p, body_p) = send_json_lang(
            &app,
            Method::POST,
            "/admin/api/config/preview",
            Some(TEST_ADMIN_TOKEN),
            Some(lang),
            Some(json!({"config": bad_mrs_classical})),
        )
        .await;
        assert_eq!(st_p, StatusCode::BAD_REQUEST);
        assert_eq!(body_p["error"], expected);
    }

    let bad_format = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [{
            "name": "bad-fmt",
            "behavior": "domain",
            "type": "http",
            "url": "https://rules.example.com/rules.json",
            "format": "json"
        }],
        "rules": [],
        "fallback": "DIRECT"
    });
    for (lang, expected) in [
        ("en", "ruleSets[0].format 'json' is unsupported (expected yaml, text, or mrs)"),
        ("zh", "ruleSets[0].format 不支持格式 'json'（仅支持 yaml、text 或 mrs）"),
    ] {
        let (st, body) = send_json_lang(
            &app,
            Method::PUT,
            "/admin/api/config",
            Some(TEST_ADMIN_TOKEN),
            Some(lang),
            Some(json!({"version": 1, "config": bad_format})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], expected);
    }

    let bad_uppercase = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [{
            "name": "bad-upper",
            "behavior": "domain",
            "type": "http",
            "url": "https://rules.example.com/rules.mrs",
            "format": "MRS"
        }],
        "rules": [],
        "fallback": "DIRECT"
    });
    let (st_up, body_up) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some("en"),
        Some(json!({"config": bad_uppercase})),
    )
    .await;
    assert_eq!(st_up, StatusCode::BAD_REQUEST);
    assert_eq!(
        body_up["error"],
        "ruleSets[0].format 'MRS' is unsupported (expected yaml, text, or mrs)"
    );

    let bad_inline_mrs = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [{
            "name": "inline-mrs",
            "behavior": "domain",
            "type": "inline",
            "payload": ["example.com"],
            "format": "mrs"
        }],
        "rules": [],
        "fallback": "DIRECT"
    });
    for (lang, expected) in [
        ("en", "ruleSets[0] 'inline-mrs': format 'mrs' is only supported on http ruleSets"),
        ("zh", "规则集 ruleSets[0] 'inline-mrs'：format 'mrs' 仅支持 http 规则集"),
    ] {
        let (st_p, body_p) = send_json_lang(
            &app,
            Method::POST,
            "/admin/api/config/preview",
            Some(TEST_ADMIN_TOKEN),
            Some(lang),
            Some(json!({"config": bad_inline_mrs})),
        )
        .await;
        assert_eq!(st_p, StatusCode::BAD_REQUEST);
        assert_eq!(body_p["error"], expected);
    }

    // 3. A pre-existing invalid draft persisted directly in SQLite (bypassing HTTP validation)
    // stays readable via GET so an operator can fix it, yet fails atomically on publish.
    store
        .save_config_draft(1, &bad_mrs_classical.to_string())
        .expect("seed invalid legacy draft");

    let (st_legacy_get, legacy_get) = send_json(
        &app,
        Method::GET,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st_legacy_get, StatusCode::OK);
    assert_eq!(legacy_get["version"], 2);

    let (st_legacy_pub, legacy_pub) = send_json_lang(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"version": 2, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_legacy_pub, StatusCode::BAD_REQUEST);
    assert_eq!(
        legacy_pub["error"],
        "ruleSets[0].format 'mrs' 不支持行为 'classical'（仅支持 domain 或 ipcidr）"
    );
    let unchanged = store.get_profile_by_email("alice@example.com").unwrap().unwrap();
    assert_eq!(unchanged.revision, 1);
    assert_eq!(unchanged.yaml, preview_yaml);

    // Operator repairs behavior to ipcidr, saves version 3, and publishes successfully.
    let fixed_cfg = json!({
        "nodes": [],
        "groups": [],
        "ruleSets": [{
            "name": "bad-classic",
            "behavior": "ipcidr",
            "type": "http",
            "url": "https://rules.example.com/classic.mrs",
            "interval": 3600,
            "format": "mrs"
        }],
        "rules": [],
        "fallback": "DIRECT"
    });
    let (st_fix, fixed) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 2, "config": fixed_cfg})),
    )
    .await;
    assert_eq!(st_fix, StatusCode::OK);
    assert_eq!(fixed["version"], 3);

    let (st_fix_pub, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 3, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_fix_pub, StatusCode::OK);
    let updated = store.get_profile_by_email("alice@example.com").unwrap().unwrap();
    assert_eq!(updated.revision, 2);
    assert!(updated.yaml.contains("behavior: ipcidr\n    format: mrs\n"));
}

#[tokio::test]
async fn admin_config_ss_http_https_save_readback_preview_redaction_publish_and_regressions() {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;

    let (_dir, store, signer, app) = test_app_with_admin(Some(TEST_ADMIN_TOKEN));

    let pw = hash_password("proto-user-pw").unwrap();
    store.create_user("alice@example.com", &pw).unwrap();

    let key16_a = BASE64_STANDARD.encode([0x11u8; 16]);
    let key16_b = BASE64_STANDARD.encode([0x22u8; 16]);
    let key32_a = BASE64_STANDARD.encode([0x33u8; 32]);
    let key32_b = BASE64_STANDARD.encode([0x44u8; 32]);
    let multi_16 = format!("{key16_a}:{key16_b}");
    let multi_32 = format!("{key32_a}:{key32_b}");

    // 1. Mixed config with legacy (anytls/hysteria2/socks5) + new (ss/http/https) nodes,
    //    including extraneous protocol fields that PUT sanitization must strip.
    let mixed_cfg = json!({
        "nodes": [
            {
                "name": "legacy-anytls",
                "type": "anytls",
                "server": "anytls.example.com",
                "port": 443,
                "password": "anytls-secret-value",
                "sni": "anytls.example.com",
                "udp": true
            },
            {
                "name": "legacy-hy2",
                "type": "hysteria2",
                "server": "hy2.example.com",
                "port": 8443,
                "password": "hy2-secret-value",
                "skipCertVerify": true
            },
            {
                "name": "legacy-socks",
                "type": "socks5",
                "server": "socks.example.com",
                "port": 1080,
                "username": "s5:user",
                "password": "socks5-secret-value",
                "udp": false,
                "dialerProxy": "legacy-anytls"
            },
            {
                "name": "ss-legacy",
                "type": "ss",
                "server": "ss1.example.com",
                "port": 8388,
                "cipher": "aes-256-gcm",
                "password": "ss-legacy-secret:pw",
                "username": "stripped-user",
                "sni": "stripped.example.com",
                "skipCertVerify": true,
                "udp": true,
                "dialerProxy": "legacy-anytls"
            },
            {
                "name": "ss-2022-aes128",
                "type": "ss",
                "server": "ss2.example.com",
                "port": 8389,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": multi_16,
                "udp": false
            },
            {
                "name": "ss-2022-aes256",
                "type": "ss",
                "server": "ss3.example.com",
                "port": 8390,
                "cipher": "2022-blake3-aes-256-gcm",
                "password": multi_32
            },
            {
                "name": "ss-2022-chacha",
                "type": "ss",
                "server": "ss4.example.com",
                "port": 8391,
                "cipher": "2022-blake3-chacha20-poly1305",
                "password": key32_a,
                "dialerProxy": "entry-grp"
            },
            {
                "name": "http-open",
                "type": "http",
                "server": "http1.example.com",
                "port": 8080,
                "udp": true,
                "sni": "stripped.example.com",
                "skipCertVerify": true,
                "cipher": "aes-128-gcm"
            },
            {
                "name": "http-auth",
                "type": "http",
                "server": "http2.example.com",
                "port": 8081,
                "username": "httpuser",
                "password": "http-secret:with:colon",
                "dialerProxy": "ss-legacy"
            },
            {
                "name": "https-strict",
                "type": "https",
                "server": "https1.example.com",
                "port": 443,
                "udp": true,
                "sni": "stripped.example.com"
            },
            {
                "name": "https-skip",
                "type": "https",
                "server": "https2.example.com",
                "port": 8443,
                "username": "httpsuser",
                "password": "https-secret-value",
                "skipCertVerify": true,
                "dialerProxy": "http-auth"
            }
        ],
        "groups": [
            {
                "name": "entry-grp",
                "type": "fallback",
                "proxies": ["legacy-anytls", "legacy-hy2", "ss-2022-aes128"],
                "url": "https://probe.example.com/generate_204",
                "interval": 60
            }
        ],
        "ruleSets": [],
        "rules": [
            {"type": "DOMAIN-SUFFIX", "value": "example.org", "target": "https-skip"}
        ],
        "fallback": "DIRECT",
        "ipv6": false
    });

    // Save via PUT /admin/api/config -> version 1
    let (st_put, saved) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 0, "config": mixed_cfg})),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK);
    assert_eq!(saved["version"], 1);

    // Readback via GET /admin/api/config verifies preservation of valid fields and stripping of irrelevant fields.
    let (st_get, fetched) = send_json(
        &app,
        Method::GET,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(fetched["version"], 1);
    let nodes = fetched["config"]["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 11);

    let ss_leg = &nodes[3];
    assert_eq!(ss_leg["type"], "ss");
    assert_eq!(ss_leg["cipher"], "aes-256-gcm");
    assert_eq!(ss_leg["password"], "ss-legacy-secret:pw");
    assert_eq!(ss_leg["udp"], true);
    assert_eq!(ss_leg["dialerProxy"], "legacy-anytls");
    assert!(ss_leg.get("username").is_none());
    assert!(ss_leg.get("sni").is_none());
    assert!(ss_leg.get("skipCertVerify").is_none());

    let http_open = &nodes[7];
    assert_eq!(http_open["type"], "http");
    assert!(http_open.get("udp").is_none());
    assert!(http_open.get("sni").is_none());
    assert!(http_open.get("skipCertVerify").is_none());
    assert!(http_open.get("cipher").is_none());

    let https_strict = &nodes[9];
    assert_eq!(https_strict["type"], "https");
    assert!(https_strict.get("udp").is_none());
    assert!(https_strict.get("sni").is_none());
    assert!(https_strict.get("skipCertVerify").is_none());

    let https_skip = &nodes[10];
    assert_eq!(https_skip["type"], "https");
    assert_eq!(https_skip["username"], "httpsuser");
    assert_eq!(https_skip["password"], "https-secret-value");
    assert_eq!(https_skip["skipCertVerify"], true);
    assert_eq!(https_skip["dialerProxy"], "http-auth");

    // 2. Preview unmasked (default and explicit maskSecrets=false) emits real secrets and exact kernel YAML.
    let (st_prev, prev) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"config": fetched["config"]})),
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);
    let raw_yaml = prev["yaml"].as_str().unwrap().to_string();

    let (st_prev_false, prev_false) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"config": fetched["config"], "maskSecrets": false})),
    )
    .await;
    assert_eq!(st_prev_false, StatusCode::OK);
    assert_eq!(prev_false["yaml"].as_str().unwrap(), raw_yaml);

    assert!(raw_yaml.contains(
        "  - name: ss-legacy\n    type: ss\n    server: ss1.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: \"ss-legacy-secret:pw\"\n    udp: true\n    dialer-proxy: legacy-anytls\n"
    ));
    assert!(raw_yaml.contains(&format!(
        "  - name: ss-2022-aes128\n    type: ss\n    server: ss2.example.com\n    port: 8389\n    cipher: 2022-blake3-aes-128-gcm\n    password: \"{multi_16}\"\n    udp: false\n"
    )));
    assert!(raw_yaml.contains(&format!(
        "  - name: ss-2022-chacha\n    type: ss\n    server: ss4.example.com\n    port: 8391\n    cipher: 2022-blake3-chacha20-poly1305\n    password: \"{key32_a}\"\n    dialer-proxy: entry-grp\n"
    )));
    assert!(raw_yaml.contains(
        "  - name: http-open\n    type: http\n    server: http1.example.com\n    port: 8080\n"
    ));
    assert!(raw_yaml.contains(
        "  - name: http-auth\n    type: http\n    server: http2.example.com\n    port: 8081\n    username: \"httpuser\"\n    password: \"http-secret:with:colon\"\n    dialer-proxy: ss-legacy\n"
    ));
    assert!(raw_yaml.contains(
        "  - name: https-strict\n    type: http\n    server: https1.example.com\n    port: 443\n    tls: true\n"
    ));
    assert!(raw_yaml.contains(
        "  - name: https-skip\n    type: http\n    server: https2.example.com\n    port: 8443\n    tls: true\n    username: \"httpsuser\"\n    password: \"https-secret-value\"\n    skip-cert-verify: true\n    dialer-proxy: http-auth\n"
    ));
    assert!(!raw_yaml.contains("type: https"));

    let (st_mask, masked) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/preview",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"config": fetched["config"], "maskSecrets": true})),
    )
    .await;
    assert_eq!(st_mask, StatusCode::OK, "redacted preview with maskSecrets=true");
    let masked_yaml = masked["yaml"].as_str().unwrap().to_string();
    for secret in [
        "anytls-secret-value",
        "hy2-secret-value",
        "socks5-secret-value",
        "ss-legacy-secret:pw",
        key16_a.as_str(),
        key16_b.as_str(),
        key32_a.as_str(),
        key32_b.as_str(),
        "http-secret:with:colon",
        "https-secret-value",
    ] {
        assert!(
            !masked_yaml.contains(secret),
            "redacted preview must not leak secret {secret}"
        );
    }
    // 9 of 11 nodes have passwords (http-open and https-strict do not).
    assert_eq!(masked_yaml.matches("password: \"********\"").count(), 9);
    assert!(masked_yaml.contains("username: \"httpuser\""));
    assert!(masked_yaml.contains("username: \"httpsuser\""));
    assert!(masked_yaml.contains("cipher: 2022-blake3-aes-128-gcm"));
    assert!(masked_yaml.contains("tls: true"));

    // Redacted preview still rejects invalid SS2022 passwords (including literal "********").
    let bad_ss2022_preview = json!({
        "nodes": [{
            "name": "bad-ss",
            "type": "ss",
            "server": "ss.example.com",
            "port": 8388,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": "********"
        }],
        "groups": [],
        "ruleSets": [],
        "rules": [],
        "fallback": "DIRECT"
    });
    for (lang, expected_sub) in [("en", "16 bytes"), ("zh", "16 字节")] {
        let (st_bad, bad_body) = send_json_lang(
            &app,
            Method::POST,
            "/admin/api/config/preview",
            Some(TEST_ADMIN_TOKEN),
            Some(lang),
            Some(json!({"config": bad_ss2022_preview, "maskSecrets": true})),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);
        assert!(
            bad_body["error"].as_str().unwrap().contains(expected_sub),
            "expected {expected_sub} in {}",
            bad_body["error"]
        );
    }

    // 4. Publish saved version 1 -> signed client /v1/config matches unmasked preview byte-for-byte.
    let (st_pub, pub_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_pub, StatusCode::OK);
    assert_eq!(pub_resp["published"], 1);

    let (_, login_body) = send_json(
        &app,
        Method::POST,
        "/v1/login",
        None,
        Some(json!({"email": "alice@example.com", "password": "proto-user-pw", "deviceId": "alice-proto"})),
    )
    .await;
    let alice_tok = serde_json::from_value::<LoginResponse>(login_body).unwrap().token;
    let (st_cfg, cfg_body) = send_json(&app, Method::GET, "/v1/config", Some(&alice_tok), None).await;
    assert_eq!(st_cfg, StatusCode::OK);
    let cfg: ConfigResponse = serde_json::from_value(cfg_body).unwrap();
    assert_eq!(cfg.revision, 1);
    assert_eq!(cfg.yaml, raw_yaml);
    verify_config_signature(
        &signer.public_key_base64(),
        &cfg.device_id,
        cfg.revision,
        cfg.expires_at,
        &cfg.yaml,
        &cfg.signature,
    )
    .expect("published config signature must verify");

    // 5. Reject unsupported cipher on PUT, and reject invalid HTTP/HTTPS auth, username colon,
    //    and dialerProxy cycles on preview (in both EN and ZH).
    let bad_cipher_cfg = json!({
        "nodes": [{
            "name": "bad-c",
            "type": "ss",
            "server": "ss.example.com",
            "port": 8388,
            "cipher": "rc4-md5",
            "password": "secret"
        }],
        "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
    });
    let (st_bc_en, bc_en) = send_json_lang(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some("en"),
        Some(json!({"version": 1, "config": bad_cipher_cfg})),
    )
    .await;
    assert_eq!(st_bc_en, StatusCode::BAD_REQUEST);
    assert!(bc_en["error"].as_str().unwrap().contains("rc4-md5"));

    let (st_bc_zh, bc_zh) = send_json_lang(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some("zh"),
        Some(json!({"version": 1, "config": bad_cipher_cfg})),
    )
    .await;
    assert_eq!(st_bc_zh, StatusCode::BAD_REQUEST);
    assert!(bc_zh["error"].as_str().unwrap().contains("不支持的加密方式"));

    let bad_previews = vec![
        // HTTP username with colon
        json!({
            "nodes": [{
                "name": "h-colon",
                "type": "http",
                "server": "h.example.com",
                "port": 8080,
                "username": "a:b",
                "password": "pw"
            }],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
        }),
        // HTTPS half-filled auth (password without username)
        json!({
            "nodes": [{
                "name": "hs-half",
                "type": "https",
                "server": "h.example.com",
                "port": 443,
                "password": "pw"
            }],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
        }),
        // SS 2022 chacha20 multi-key rejected
        json!({
            "nodes": [{
                "name": "cc-multi",
                "type": "ss",
                "server": "ss.example.com",
                "port": 8388,
                "cipher": "2022-blake3-chacha20-poly1305",
                "password": multi_32
            }],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
        }),
        // Cycle across ss -> http -> https -> ss
        json!({
            "nodes": [
                {"name": "n-ss", "type": "ss", "server": "a.example.com", "port": 8388, "cipher": "aes-128-gcm", "password": "pw", "dialerProxy": "n-http"},
                {"name": "n-http", "type": "http", "server": "b.example.com", "port": 8080, "dialerProxy": "n-https"},
                {"name": "n-https", "type": "https", "server": "c.example.com", "port": 443, "dialerProxy": "n-ss"}
            ],
            "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
        }),
    ];
    for (idx, bad) in bad_previews.into_iter().enumerate() {
        let (st, body) = send_json(
            &app,
            Method::POST,
            "/admin/api/config/preview",
            Some(TEST_ADMIN_TOKEN),
            Some(json!({"config": bad})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "bad preview #{idx} must fail");
        assert!(body["error"].as_str().is_some_and(|s| !s.is_empty()));
    }

    // 6. WIP incomplete ss/https draft saves on PUT, reads back on GET, and fails atomically on publish.
    let wip_cfg = json!({
        "nodes": [
            {"name": "wip-ss", "type": "ss", "server": "ss.example.com", "port": 8388, "cipher": "2022-blake3-aes-256-gcm", "password": "wip"},
            {"name": "wip-https", "type": "https", "server": "h.example.com", "port": 443, "username": "u:bad", "password": "pw"}
        ],
        "groups": [], "ruleSets": [], "rules": [], "fallback": "DIRECT"
    });
    let (st_wip, wip_saved) = send_json(
        &app,
        Method::PUT,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 1, "config": wip_cfg})),
    )
    .await;
    assert_eq!(st_wip, StatusCode::OK);
    assert_eq!(wip_saved["version"], 2);

    let (st_wip_pub, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 2, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_wip_pub, StatusCode::BAD_REQUEST);
    let unchanged = store.get_profile_by_email("alice@example.com").unwrap().unwrap();
    assert_eq!(unchanged.revision, 1);
    assert_eq!(unchanged.yaml, raw_yaml);

    // 7. Regression: pre-existing legacy draft in SQLite (without `cipher`) reads back via GET and publishes cleanly.
    store
        .save_config_draft(2, &valid_full_config_json().to_string())
        .expect("seed legacy draft");
    let (st_leg_get, leg_get) = send_json(
        &app,
        Method::GET,
        "/admin/api/config",
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st_leg_get, StatusCode::OK);
    assert_eq!(leg_get["version"], 3);
    assert!(leg_get["config"]["nodes"][0].get("cipher").is_none());

    let (st_leg_pub, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/config/publish",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"version": 3, "emails": ["alice@example.com"]})),
    )
    .await;
    assert_eq!(st_leg_pub, StatusCode::OK);
    let rep = store.get_profile_by_email("alice@example.com").unwrap().unwrap();
    assert_eq!(rep.revision, 2);
    assert!(rep.yaml.contains("type: anytls"));
    assert!(rep.yaml.contains("type: hysteria2"));
    assert!(rep.yaml.contains("type: socks5"));
}
