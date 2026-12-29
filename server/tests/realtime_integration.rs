use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as WsHeaderValue;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

use dingo_server::api::{
    build_router, validate_public_url, AppState, ConfigResponse, LoginLimiter, LoginLimiterConfig,
    LoginResponse,
};
use dingo_server::crypto::{
    hash_password, verify_config_signature, AdminTokenVerifier, ProfileSigner,
};
use dingo_server::realtime::{RealtimeConfig, RealtimeHub};
use dingo_server::store::{Store, SIGNING_KEY_FILENAME};

const TEST_ADMIN_TOKEN: &str = "dingo-rt-admin-token-0123456789abcdef0123456789abcdef";

type ClientWs = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct TestServer {
    _dir: TempDir,
    addr: SocketAddr,
    store: Store,
    signer: Arc<ProfileSigner>,
    realtime: Arc<RealtimeHub>,
    client: reqwest::Client,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl TestServer {
    async fn start(
        admin_token: Option<&str>,
        public_url: Option<&str>,
        rt_config: RealtimeConfig,
        login_config: LoginLimiterConfig,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Store::open_in_dir(dir.path()).expect("open store");
        let (signer, _) =
            ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).expect("signer");
        let signer = Arc::new(signer);
        let realtime = Arc::new(RealtimeHub::new(rt_config));
        let login_limiter = Arc::new(LoginLimiter::new(login_config));
        let verifier = admin_token
            .map(|t| Arc::new(AdminTokenVerifier::from_token(t).expect("valid admin token")));

        let state = AppState::new(store.clone(), signer.clone(), 3600, verifier)
            .with_public_url(public_url.map(str::to_string))
            .with_realtime(realtime.clone())
            .with_login_limiter(login_limiter);

        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Self {
            _dir: dir,
            addr,
            store,
            signer,
            realtime,
            client: reqwest::Client::new(),
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    fn http_url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{}", self.addr, path)
    }

    async fn login(&self, email: &str, password: &str, device_id: &str) -> String {
        let resp = self
            .client
            .post(self.http_url("/v1/login"))
            .json(&json!({
                "email": email,
                "password": password,
                "deviceId": device_id
            }))
            .send()
            .await
            .expect("login request");
        assert_eq!(resp.status(), StatusCode::OK, "login must succeed");
        let parsed: LoginResponse = resp.json().await.expect("login json");
        parsed.token
    }

    async fn admin_get(&self, path: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .get(self.http_url(path))
            .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
            .send()
            .await
            .expect("admin get");
        let status = resp.status();
        let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        (status, val)
    }

    async fn admin_post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.http_url(path))
            .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
            .json(&body)
            .send()
            .await
            .expect("admin post");
        let status = resp.status();
        let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        (status, val)
    }

    async fn admin_put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .client
            .put(self.http_url(path))
            .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
            .json(&body)
            .send()
            .await
            .expect("admin put");
        let status = resp.status();
        let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        (status, val)
    }

    async fn connect_ws(&self, token: &str) -> ClientWs {
        let mut req = self.ws_url("/v1/events").into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            WsHeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let (ws, resp) = connect_async(req).await.expect("ws connect must succeed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        ws
    }
}

async fn recv_json_event(ws: &mut ClientWs, wait: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for WS JSON event");
        let msg = timeout(remaining, ws.next())
            .await
            .expect("timed out waiting for WS frame")
            .expect("WS stream closed unexpectedly")
            .expect("WS frame error");
        match msg {
            WsMessage::Text(txt) => {
                return serde_json::from_str(&txt).expect("valid JSON from server");
            }
            WsMessage::Ping(p) => {
                let _ = ws.send(WsMessage::Pong(p)).await;
            }
            WsMessage::Pong(_) => {}
            other => panic!("unexpected WS message while waiting for JSON event: {other:?}"),
        }
    }
}

async fn assert_no_json_event(ws: &mut ClientWs, wait: Duration) {
    let res = timeout(wait, ws.next()).await;
    match res {
        Err(_) => {} // Expected timeout: no unexpected event delivered
        Ok(Some(Ok(WsMessage::Ping(p)))) => {
            let _ = ws.send(WsMessage::Pong(p)).await;
        }
        Ok(other) => panic!("expected no WS event, but received: {other:?}"),
    }
}

async fn assert_ws_closes(ws: &mut ClientWs, wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for WS close");
        match timeout(remaining, ws.next()).await {
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
            Ok(Some(Ok(WsMessage::Ping(p)))) => {
                let _ = ws.send(WsMessage::Pong(p)).await;
            }
            Ok(Some(Ok(other))) => panic!("expected WS close, got {other:?}"),
            Err(_) => panic!("timed out waiting for WS close"),
        }
    }
}

async fn send_ws_json(ws: &mut ClientWs, payload: Value) {
    ws.send(WsMessage::Text(payload.to_string().into()))
        .await
        .expect("send ws json");
}

fn minimal_valid_config_json(server_host: &str) -> Value {
    json!({
        "nodes": [
            {
                "name": "node-1",
                "type": "anytls",
                "server": server_host,
                "port": 443,
                "password": "node-password-123",
                "sni": server_host,
                "udp": true
            }
        ],
        "groups": [
            {
                "name": "Proxy",
                "type": "fallback",
                "proxies": ["node-1"],
                "url": "https://probe.example.com/generate_204",
                "interval": 60
            }
        ],
        "ruleSets": [],
        "rules": [
            { "type": "DOMAIN-SUFFIX", "value": "example.com", "target": "Proxy" }
        ],
        "fallback": "DIRECT",
        "ipv6": false
    })
}

fn dingo_server_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_dingo-server"))
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn ws_auth_isolation_no_url_tokens_and_connection_limits() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            max_connections: 1,
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("ws-auth-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();
    let alice_tok = srv.login("alice@example.com", "ws-auth-pw-123", "dev-a1").await;
    let bob_tok = srv.login("bob@example.com", "ws-auth-pw-123", "dev-b1").await;

    // 1. Missing Authorization header -> 401
    let req = srv.ws_url("/v1/events").into_client_request().unwrap();
    let err = connect_async(req).await.expect_err("missing auth must fail");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP rejection, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid token in URL query only (no Authorization header) -> 401
    let req = srv
        .ws_url(&format!("/v1/events?token={alice_tok}"))
        .into_client_request()
        .unwrap();
    let err = connect_async(req)
        .await
        .expect_err("URL token without header must fail");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP 401, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Valid Authorization header + ?token= in URL -> 400 (never allow tokens in URLs)
    let mut req = srv
        .ws_url(&format!("/v1/events?token={alice_tok}"))
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        WsHeaderValue::from_str(&format!("Bearer {alice_tok}")).unwrap(),
    );
    let err = connect_async(req)
        .await
        .expect_err("token in URL must be rejected even with header");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP 400, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. Admin token cannot upgrade client /v1/events -> 401
    let mut req = srv.ws_url("/v1/events").into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        WsHeaderValue::from_str(&format!("Bearer {TEST_ADMIN_TOKEN}")).unwrap(),
    );
    let err = connect_async(req)
        .await
        .expect_err("admin token must not open client WS");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP 401, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Alice connects cleanly (fills max_connections = 1)
    let mut ws_alice = srv.connect_ws(&alice_tok).await;
    sleep(Duration::from_millis(50)).await;
    assert_eq!(srv.realtime.active_connection_count(), 1);

    // 6. Bob gets 503 Service Unavailable while capacity is full
    let mut req = srv.ws_url("/v1/events").into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        WsHeaderValue::from_str(&format!("Bearer {bob_tok}")).unwrap(),
    );
    let err = connect_async(req)
        .await
        .expect_err("must reject when hub max_connections reached");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP 503, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 7. Alice replacing her OWN connection still succeeds even at capacity = 1
    let mut ws_alice2 = srv.connect_ws(&alice_tok).await;
    assert_ws_closes(&mut ws_alice, Duration::from_secs(2)).await;
    sleep(Duration::from_millis(50)).await;
    assert_eq!(srv.realtime.active_connection_count(), 1);

    // Close Alice's replacement connection and verify revoked token is rejected
    let _ = ws_alice2.close(None).await;
    srv.store
        .revoke_device("dev-a1", Some("alice@example.com"))
        .unwrap();
    let mut req = srv.ws_url("/v1/events").into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        WsHeaderValue::from_str(&format!("Bearer {alice_tok}")).unwrap(),
    );
    let err = connect_async(req)
        .await
        .expect_err("revoked token must be rejected");
    let tokio_tungstenite::tungstenite::Error::Http(resp) = err else {
        panic!("expected HTTP 401, got {err:?}");
    };
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_service_setup_endpoint_validation_and_cli_startup() {
    // Unit check URL validation rules (HTTPS required except loopback HTTP; no creds/query/fragment)
    assert_eq!(
        validate_public_url("https://vpn.example.com/").unwrap(),
        "https://vpn.example.com"
    );
    assert_eq!(
        validate_public_url("https://vpn.example.com:8443/dingo/").unwrap(),
        "https://vpn.example.com:8443/dingo"
    );
    assert_eq!(
        validate_public_url("http://127.0.0.1:8787/").unwrap(),
        "http://127.0.0.1:8787"
    );
    assert_eq!(
        validate_public_url("http://localhost:8787").unwrap(),
        "http://localhost:8787"
    );
    assert_eq!(
        validate_public_url("http://[::1]:8787/").unwrap(),
        "http://[::1]:8787"
    );
    for bad in [
        "",
        "   ",
        "http://vpn.example.com",
        "https://user:pass@vpn.example.com",
        "https://vpn.example.com?foo=bar",
        "https://vpn.example.com#frag",
        "ftp://vpn.example.com",
        "javascript:alert(1)",
        "https://vpn.example.com/\n",
    ] {
        assert!(
            validate_public_url(bad).is_err(),
            "expected invalid publicUrl to fail: {bad:?}"
        );
    }

    // Without DINGO_PUBLIC_URL -> publicUrl is null
    let srv_none = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("svc-user-pw").unwrap();
    srv_none
        .store
        .create_user("alice@example.com", &pw)
        .unwrap();
    let client_tok = srv_none
        .login("alice@example.com", "svc-user-pw", "dev-svc")
        .await;

    // Auth isolation on /admin/api/service
    let resp = srv_none
        .client
        .get(srv_none.http_url("/admin/api/service"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = srv_none
        .client
        .get(srv_none.http_url("/admin/api/service"))
        .header(header::AUTHORIZATION, format!("Bearer {client_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = srv_none
        .client
        .get(srv_none.http_url("/admin/api/service"))
        .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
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
            .get(header::X_FRAME_OPTIONS)
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    let body: Value = resp.json().await.unwrap();
    assert!(body["publicUrl"].is_null());
    assert_eq!(body["publicKey"], srv_none.signer.public_key_base64());
    assert_eq!(
        STANDARD
            .decode(body["publicKey"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));

    // Verify /admin/ CSP explicitly includes connect-src 'self'
    let html_resp = srv_none
        .client
        .get(srv_none.http_url("/admin/"))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let csp = html_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("connect-src 'self'"));

    // CLI serve with invalid DINGO_PUBLIC_URL fails fast before binding
    let cli_dir = TempDir::new().unwrap();
    let bad_status = Command::new(dingo_server_bin())
        .args(["--data-dir", cli_dir.path().to_str().unwrap(), "serve", "--bind", "127.0.0.1:0"])
        .env("DINGO_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
        .env("DINGO_PUBLIC_URL", "http://public.example.com")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn invalid serve");
    assert!(!bad_status.success(), "non-loopback HTTP DINGO_PUBLIC_URL must fail startup");

    // CLI serve returns the normalized publicUrl and package version.
    let mut child = Command::new(dingo_server_bin())
        .args(["--data-dir", cli_dir.path().to_str().unwrap(), "serve", "--bind", "127.0.0.1:0"])
        .env("DINGO_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
        .env("DINGO_PUBLIC_URL", "https://vpn.example.com/")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn valid serve");

    let stdout = child.stdout.take().unwrap();
    let _guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout);
    let mut listen_url = String::new();
    let mut config_key = String::new();
    for _ in 0..10 {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("dingo-server listening on ") {
            listen_url = rest.to_string();
        }
        if let Some(rest) = trimmed.strip_prefix("DINGO_CONFIG_KEY=") {
            config_key = rest.to_string();
        }
        if !listen_url.is_empty() && !config_key.is_empty() {
            break;
        }
    }
    assert!(!listen_url.is_empty());
    assert!(!config_key.is_empty());

    let http = reqwest::Client::new();
    let svc_body: Value = http
        .get(format!("{listen_url}/admin/api/service"))
        .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(svc_body["publicUrl"], "https://vpn.example.com");
    assert_eq!(svc_body["publicKey"], config_key);
    assert_eq!(svc_body["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn live_watch_lease_flow_sanitization_bounds_and_offline_sessions() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            watch_ttl: Duration::from_millis(350),
            db_poll_interval: Duration::from_secs(10),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("live-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store
        .set_profile("alice@example.com", "mode: rule\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();

    let tok_online = srv.login("alice@example.com", "live-pw-123", "dev-online").await;
    let _tok_offline = srv.login("alice@example.com", "live-pw-123", "dev-offline").await;

    let mut ws = srv.connect_ws(&tok_online).await;
    // Initial reconciliation push for revision 1
    let ev = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(ev, json!({"type": "config.updated", "revision": 1}));

    // Invalid watch query -> 400 (en and zh)
    let (st_bad, body_bad) = srv.admin_get("/admin/api/live?watch=yes").await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    assert_eq!(body_bad["error"], "'watch' must be 0 or 1");

    let resp_zh = srv
        .client
        .get(srv.http_url("/admin/api/live?watch=2"))
        .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
        .header(header::ACCEPT_LANGUAGE, "zh-CN")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_zh.status(), StatusCode::BAD_REQUEST);
    let body_zh: Value = resp_zh.json().await.unwrap();
    assert_eq!(body_zh["error"], "参数 'watch' 必须为 0 或 1");

    // Polling without watch or with watch=0 does NOT turn on streaming
    let (st, live0) = srv.admin_get("/admin/api/live").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(live0["devices"].as_array().unwrap().len(), 2);
    let (st, _) = srv.admin_get("/admin/api/live?watch=0").await;
    assert_eq!(st, StatusCode::OK);
    assert_no_json_event(&mut ws, Duration::from_millis(120)).await;

    // Send heartbeat including spoofed identity fields (must be ignored)
    send_ws_json(
        &mut ws,
        json!({
            "type": "heartbeat",
            "email": "spoofed@example.com",
            "deviceId": "dev-offline",
            "revision": 1,
            "state": "connected",
            "uploaded": 1024,
            "downloaded": 4096,
            "activeTcp": 3
        }),
    )
    .await;

    // Polling with watch=1 turns on watch mode immediately
    let (st, _) = srv.admin_get("/admin/api/live?watch=1").await;
    assert_eq!(st, StatusCode::OK);
    let ev = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(ev, json!({"type": "watch", "enabled": true}));

    // Send >128 flows including malicious/dirty entries to verify sanitization and <=128 bound
    let mut flows = Vec::with_capacity(135);
    flows.push(json!({
        "id": "<script>alert(1)</script>",
        "startedAt": 1700000000000u64,
        "endedAt": 0,
        "domain": "bad-id.example.com",
        "uploaded": 1,
        "downloaded": 2
    }));
    flows.push(json!({
        "id": "dirty-flow",
        "startedAt": 1700000000001u64,
        "endedAt": 0,
        "domain": "1.2.3.4",
        "uploaded": 50,
        "downloaded": 60,
        "rule": "https://evil.example/path",
        "policy": "Proxy",
        "outbound": "[::1]:443",
        "count": 0,
        "network": "icmp",
        "status": "unknown-status",
        "latencyMs": null
    }));
    for i in 0..133u64 {
        flows.push(json!({
            "id": format!("flow-{i}"),
            "startedAt": 1700000001000u64 + i,
            "endedAt": 0,
            "domain": format!("h{i}.example.com"),
            "uploaded": 10 + i,
            "downloaded": 20 + i,
            "rule": "DOMAIN-SUFFIX",
            "policy": "Proxy",
            "outbound": "HK-01",
            "count": 1,
            "network": "TCP",
            "status": "active",
            "latencyMs": 15
        }));
    }
    send_ws_json(
        &mut ws,
        json!({
            "type": "connections",
            "flows": flows,
            "partial": false
        }),
    )
    .await;
    sleep(Duration::from_millis(60)).await;

    let (st, live1) = srv.admin_get("/admin/api/live?watch=1").await;
    assert_eq!(st, StatusCode::OK);
    let devices = live1["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);

    let online_dev = devices
        .iter()
        .find(|d| d["deviceId"] == "dev-online")
        .expect("online device present");
    assert_eq!(online_dev["email"], "alice@example.com");
    assert_eq!(online_dev["online"], true);
    assert_eq!(online_dev["revision"], 1);
    assert_eq!(online_dev["targetRevision"], 1);
    assert_eq!(online_dev["state"], "connected");
    assert_eq!(online_dev["applyStatus"], "applied");
    assert_eq!(online_dev["uploaded"], 1024);
    assert_eq!(online_dev["downloaded"], 4096);
    assert_eq!(online_dev["activeTcp"], 3);
    assert_eq!(online_dev["partial"], true, "exceeding 128 flows sets partial=true");
    let live_flows = online_dev["flows"].as_array().unwrap();
    assert!(live_flows.len() <= 128);
    assert!(
        !live_flows.iter().any(|f| f["id"].as_str().unwrap().contains("<script>")),
        "malicious id row must be dropped"
    );
    let dirty = live_flows
        .iter()
        .find(|f| f["id"] == "dirty-flow")
        .expect("sanitized dirty-flow kept");
    assert_eq!(dirty["domain"], "");
    assert_eq!(dirty["rule"], "");
    assert_eq!(dirty["policy"], "Proxy");
    assert_eq!(dirty["outbound"], "");
    assert_eq!(dirty["count"], 1);
    assert!(dirty.get("network").is_none());
    assert!(dirty.get("status").is_none());
    assert!(dirty.get("latencyMs").is_none());

    let clean = live_flows
        .iter()
        .find(|f| f["id"] == "flow-0")
        .expect("clean flow present");
    assert_eq!(clean["domain"], "h0.example.com");
    assert_eq!(clean["network"], "tcp");
    assert_eq!(clean["status"], "active");
    assert_eq!(clean["latencyMs"], 15);

    let offline_dev = devices
        .iter()
        .find(|d| d["deviceId"] == "dev-offline")
        .expect("offline session included");
    assert_eq!(offline_dev["online"], false);
    assert_eq!(offline_dev["applyStatus"], "offline");
    assert_eq!(offline_dev["state"], "disconnected");
    assert_eq!(offline_dev["revision"], 0);
    assert_eq!(offline_dev["targetRevision"], 1);
    assert_eq!(offline_dev["flows"].as_array().unwrap().len(), 0);

    // Second connections snapshot REPLACES prior active set
    send_ws_json(
        &mut ws,
        json!({
            "type": "connections",
            "flows": [{
                "id": "replacement-flow",
                "startedAt": 1700000009000u64,
                "endedAt": 0,
                "domain": "fresh.example.com",
                "uploaded": 7,
                "downloaded": 8,
                "rule": "MATCH",
                "policy": "DIRECT",
                "outbound": "DIRECT",
                "count": 1,
                "network": "udp",
                "status": "active"
            }],
            "partial": false
        }),
    )
    .await;
    sleep(Duration::from_millis(50)).await;

    let (_, live2) = srv.admin_get("/admin/api/live?watch=0").await;
    let online_dev2 = live2["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-online")
        .unwrap();
    assert_eq!(online_dev2["partial"], false);
    let replaced_flows = online_dev2["flows"].as_array().unwrap();
    assert_eq!(replaced_flows.len(), 1);
    assert_eq!(replaced_flows[0]["id"], "replacement-flow");
    assert_eq!(replaced_flows[0]["network"], "udp");

    // Polling with watch=0 does NOT keep streaming alive; watch expires and notifies client
    let ev_off = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(ev_off, json!({"type": "watch", "enabled": false}));

    // Cached live flows are cleared once watch turns off
    let (_, live3) = srv.admin_get("/admin/api/live?watch=0").await;
    let online_dev3 = live3["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-online")
        .unwrap();
    assert_eq!(online_dev3["flows"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn publish_push_authenticated_matching_and_revision_feedback() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("pub-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();

    let tok_a1 = srv.login("alice@example.com", "pub-pw-123", "dev-a1").await;
    let tok_a2 = srv.login("alice@example.com", "pub-pw-123", "dev-a2").await;
    let tok_b1 = srv.login("bob@example.com", "pub-pw-123", "dev-b1").await;

    let mut ws_a1 = srv.connect_ws(&tok_a1).await;
    let mut ws_a2 = srv.connect_ws(&tok_a2).await;
    let mut ws_b1 = srv.connect_ws(&tok_b1).await;
    sleep(Duration::from_millis(50)).await;

    // Save draft v1 and publish ONLY to Alice
    let (st, draft1) = srv
        .admin_put(
            "/admin/api/config",
            json!({ "version": 0, "config": minimal_valid_config_json("entry1.example.com") }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(draft1["version"], 1);

    let (st, pub1) = srv
        .admin_post(
            "/admin/api/config/publish",
            json!({ "version": 1, "emails": ["ALICE@example.com", "alice@example.com"] }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub1["published"], 1);
    assert_eq!(
        pub1["targets"],
        json!([{"email": "alice@example.com", "revision": 1}])
    );

    // Only Alice's devices receive config.updated(1); Bob receives nothing
    assert_eq!(
        recv_json_event(&mut ws_a1, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 1})
    );
    assert_eq!(
        recv_json_event(&mut ws_a2, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 1})
    );
    assert_no_json_event(&mut ws_b1, Duration::from_millis(120)).await;

    // Alice dev-a1 fetches signed config, verifies Ed25519 signature, reports config.applied(1)
    let cfg_resp: ConfigResponse = srv
        .client
        .get(srv.http_url("/v1/config"))
        .header(header::AUTHORIZATION, format!("Bearer {tok_a1}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_resp.revision, 1);
    verify_config_signature(
        &srv.signer.public_key_base64(),
        &cfg_resp.device_id,
        cfg_resp.revision,
        cfg_resp.expires_at,
        &cfg_resp.yaml,
        &cfg_resp.signature,
    )
    .expect("signature must verify");

    send_ws_json(&mut ws_a1, json!({"type": "config.applied", "revision": 1})).await;
    sleep(Duration::from_millis(50)).await;

    let (_, live) = srv.admin_get("/admin/api/live?watch=0").await;
    let devs = live["devices"].as_array().unwrap();
    let d_a1 = devs.iter().find(|d| d["deviceId"] == "dev-a1").unwrap();
    let d_a2 = devs.iter().find(|d| d["deviceId"] == "dev-a2").unwrap();
    assert_eq!(d_a1["applyStatus"], "applied");
    assert_eq!(d_a1["revision"], 1);
    assert_eq!(d_a1["targetRevision"], 1);
    assert_eq!(d_a2["applyStatus"], "pending");
    assert_eq!(d_a2["revision"], 0);
    assert_eq!(d_a2["targetRevision"], 1);

    // Publish rev 2 to Alice; dev-a1 reports config.failed(2) with extra sensitive field (must be omitted)
    let (st, _) = srv
        .admin_put(
            "/admin/api/config",
            json!({ "version": 1, "config": minimal_valid_config_json("entry2.example.com") }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, pub2) = srv
        .admin_post(
            "/admin/api/config/publish",
            json!({ "version": 2, "emails": ["alice@example.com"] }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        pub2["targets"],
        json!([{"email": "alice@example.com", "revision": 2}])
    );
    assert_eq!(
        recv_json_event(&mut ws_a1, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 2})
    );

    send_ws_json(
        &mut ws_a1,
        json!({"type": "config.failed", "revision": 2, "error": "secret-yaml-line-99",
            "resource": "ruleProvider", "stage": "apply",
            "reason": "https://secret-yaml-line-99.example/?token=1"}),
    )
    .await;
    send_ws_json(
        &mut ws_a1,
        json!({"type": "heartbeat", "revision": 1, "state": "connected", "uploaded": 10, "downloaded": 20, "activeTcp": 1}),
    )
    .await;
    sleep(Duration::from_millis(60)).await;

    // Must not re-spam config.updated(2) after heartbeat while failed, and must not leak error text
    assert_no_json_event(&mut ws_a1, Duration::from_millis(120)).await;
    let (_, live_fail) = srv.admin_get("/admin/api/live?watch=0").await;
    assert!(!live_fail.to_string().contains("secret-yaml-line-99"));
    let d_a1_fail = live_fail["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-a1")
        .unwrap();
    assert_eq!(d_a1_fail["revision"], 1);
    assert_eq!(d_a1_fail["targetRevision"], 2);
    assert_eq!(d_a1_fail["applyStatus"], "failed");
    assert_eq!(
        d_a1_fail["failure"],
        json!({"resource": "ruleProvider", "stage": "apply"})
    );

    // Older clients report only the revision: still failed, with no diagnostics.
    send_ws_json(&mut ws_a1, json!({"type": "config.failed", "revision": 2})).await;
    sleep(Duration::from_millis(50)).await;
    let (_, live_legacy) = srv.admin_get("/admin/api/live?watch=0").await;
    let d_a1_legacy = live_legacy["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-a1")
        .unwrap();
    assert_eq!(d_a1_legacy["applyStatus"], "failed");
    assert!(d_a1_legacy.get("failure").is_none());

    // A rejected engine start: the revision 0 heartbeat must not clear the failure.
    send_ws_json(
        &mut ws_a1,
        json!({"type": "config.failed", "revision": 2,
            "resource": "geoData", "stage": "apply", "reason": "fileMissing"}),
    )
    .await;
    send_ws_json(
        &mut ws_a1,
        json!({"type": "heartbeat", "revision": 0, "state": "error", "uploaded": 0, "downloaded": 0, "activeTcp": 0}),
    )
    .await;
    sleep(Duration::from_millis(60)).await;
    let (_, live_start) = srv.admin_get("/admin/api/live?watch=0").await;
    let d_a1_start = live_start["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-a1")
        .unwrap();
    assert_eq!(d_a1_start["applyStatus"], "failed");
    assert_eq!(d_a1_start["state"], "error");
    assert_eq!(
        d_a1_start["failure"],
        json!({"resource": "geoData", "stage": "apply", "reason": "fileMissing"})
    );

    // Publish rev 3 -> clears prior failure -> pending -> config.applied(3) -> applied
    let (st, pub3) = srv
        .admin_post(
            "/admin/api/config/publish",
            json!({ "version": 2, "emails": ["alice@example.com"] }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        pub3["targets"],
        json!([{"email": "alice@example.com", "revision": 3}])
    );
    assert_eq!(
        recv_json_event(&mut ws_a1, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 3})
    );

    let (_, live_pend) = srv.admin_get("/admin/api/live?watch=0").await;
    let d_a1_pend = live_pend["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-a1")
        .unwrap();
    assert_eq!(d_a1_pend["applyStatus"], "pending");

    send_ws_json(&mut ws_a1, json!({"type": "config.applied", "revision": 3})).await;
    sleep(Duration::from_millis(50)).await;
    let (_, live_ok) = srv.admin_get("/admin/api/live?watch=0").await;
    let d_a1_ok = live_ok["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-a1")
        .unwrap();
    assert_eq!(d_a1_ok["revision"], 3);
    assert_eq!(d_a1_ok["targetRevision"], 3);
    assert_eq!(d_a1_ok["applyStatus"], "applied");
}

#[tokio::test]
async fn revocation_push_covers_admin_logout_relogin_and_out_of_process_db_poll() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            db_poll_interval: Duration::from_millis(100),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("rev-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();
    srv.store.create_user("carol@example.com", &pw).unwrap();

    let tok_a1 = srv.login("alice@example.com", "rev-pw-123", "dev-a1").await;
    let tok_a2 = srv.login("alice@example.com", "rev-pw-123", "dev-a2").await;
    let tok_b1 = srv.login("bob@example.com", "rev-pw-123", "dev-b1").await;
    let tok_c1 = srv.login("carol@example.com", "rev-pw-123", "dev-c1").await;

    let mut ws_a1 = srv.connect_ws(&tok_a1).await;
    let mut ws_a2 = srv.connect_ws(&tok_a2).await;
    let mut ws_b1 = srv.connect_ws(&tok_b1).await;
    let mut ws_c1 = srv.connect_ws(&tok_c1).await;
    sleep(Duration::from_millis(50)).await;

    // 1. Admin revokes only alice/dev-a1 -> only ws_a1 gets session.revoked & closes
    let (st, _) = srv
        .admin_post(
            "/admin/api/devices/revoke",
            json!({"email": "alice@example.com", "deviceId": "dev-a1"}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        recv_json_event(&mut ws_a1, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws_a1, Duration::from_secs(2)).await;
    assert_no_json_event(&mut ws_a2, Duration::from_millis(120)).await;

    // 2. Re-login on alice/dev-a2 rotates session -> old ws_a2 gets session.revoked & closes
    let tok_a2_new = srv.login("alice@example.com", "rev-pw-123", "dev-a2").await;
    assert_eq!(
        recv_json_event(&mut ws_a2, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws_a2, Duration::from_secs(2)).await;

    // 3. Connect new alice/dev-a2 session, then POST /v1/logout -> gets session.revoked & closes
    let mut ws_a2_new = srv.connect_ws(&tok_a2_new).await;
    let resp = srv
        .client
        .post(srv.http_url("/v1/logout"))
        .header(header::AUTHORIZATION, format!("Bearer {tok_a2_new}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        recv_json_event(&mut ws_a2_new, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws_a2_new, Duration::from_secs(2)).await;

    // 4. Admin disables Bob -> ws_b1 gets session.revoked & closes
    let (st, _) = srv
        .admin_post(
            "/admin/api/users/update",
            json!({"email": "bob@example.com", "disabled": true}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        recv_json_event(&mut ws_b1, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws_b1, Duration::from_secs(2)).await;

    // 5. Out-of-process CLI simulation via direct Store calls for Carol:
    //    profile set -> periodic DB check pushes config.updated(1);
    //    device revoke -> periodic DB check pushes session.revoked & closes.
    srv.store
        .set_profile("carol@example.com", "mode: rule\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();
    assert_eq!(
        recv_json_event(&mut ws_c1, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 1})
    );

    srv.store
        .revoke_device("dev-c1", Some("carol@example.com"))
        .unwrap();
    assert_eq!(
        recv_json_event(&mut ws_c1, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws_c1, Duration::from_secs(2)).await;

    sleep(Duration::from_millis(60)).await;
    let (_, live_final) = srv.admin_get("/admin/api/live?watch=0").await;
    assert_eq!(live_final["devices"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn reconnect_reconciles_missed_updates_and_local_rollbacks() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("reconn-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store
        .set_profile("alice@example.com", "mode: rule\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();

    let tok = srv.login("alice@example.com", "reconn-pw-123", "dev-r1").await;

    // Connect, receive rev 1, confirm applied, disconnect
    let mut ws1 = srv.connect_ws(&tok).await;
    assert_eq!(
        recv_json_event(&mut ws1, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 1})
    );
    send_ws_json(&mut ws1, json!({"type": "config.applied", "revision": 1})).await;
    sleep(Duration::from_millis(40)).await;
    let _ = ws1.close(None).await;
    sleep(Duration::from_millis(60)).await;

    let (_, live_off) = srv.admin_get("/admin/api/live?watch=0").await;
    let d_off = &live_off["devices"][0];
    assert_eq!(d_off["online"], false);
    assert_eq!(d_off["applyStatus"], "offline");
    assert_eq!(d_off["revision"], 1);

    // Bump profile to rev 2 while device is offline
    srv.store.bump_profile_revision("alice@example.com").unwrap();

    // Reconnect -> immediately receives config.updated(2)
    let mut ws2 = srv.connect_ws(&tok).await;
    assert_eq!(
        recv_json_event(&mut ws2, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 2})
    );
    send_ws_json(&mut ws2, json!({"type": "config.applied", "revision": 2})).await;
    sleep(Duration::from_millis(40)).await;
    let _ = ws2.close(None).await;
    sleep(Duration::from_millis(60)).await;

    // Reconnect again when already confirmed at rev 2 -> no spurious push
    let mut ws3 = srv.connect_ws(&tok).await;
    assert_no_json_event(&mut ws3, Duration::from_millis(120)).await;

    // If client reports a rolled-back local revision (1 < 2) in heartbeat, server reconciles immediately
    send_ws_json(
        &mut ws3,
        json!({"type": "heartbeat", "revision": 1, "state": "connected", "uploaded": 0, "downloaded": 0, "activeTcp": 0}),
    )
    .await;
    assert_eq!(
        recv_json_event(&mut ws3, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 2})
    );
}

#[tokio::test]
async fn diagnostics_13_extensions_filtering_validation_and_legacy_compat() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("diag13-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    let tok = srv.login("alice@example.com", "diag13-pw-123", "dev-d1").await;

    let now_ts = dingo_server::store::now_ms();
    // 1. Legacy 1.2 payload (optional fields omitted) + 1.3 extended payloads
    let resp = srv
        .client
        .post(srv.http_url("/v1/diagnostics"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .json(&json!({
            "connections": [
                {
                    "id": Uuid::new_v4().to_string(),
                    "startedAt": now_ts - 5_000,
                    "endedAt": now_ts - 4_000,
                    "domain": "legacy.example.com",
                    "uploaded": 100,
                    "downloaded": 200,
                    "route": ["DIRECT"]
                },
                {
                    "id": Uuid::new_v4().to_string(),
                    "startedAt": now_ts - 3_000,
                    "endedAt": now_ts - 2_000,
                    "domain": "api.example.com",
                    "uploaded": 300,
                    "downloaded": 400,
                    "route": ["Proxy", "HK-01"],
                    "rule": "DOMAIN-SUFFIX",
                    "policy": "Proxy",
                    "outbound": "HK-01",
                    "network": "TCP",
                    "status": "closed",
                    "latencyMs": 37
                },
                {
                    "id": Uuid::new_v4().to_string(),
                    "startedAt": now_ts - 1_500,
                    "endedAt": now_ts - 1_000,
                    "domain": "ads.example.com",
                    "uploaded": 10,
                    "downloaded": 0,
                    "route": ["REJECT"],
                    "rule": "RULE-SET",
                    "policy": "REJECT",
                    "outbound": "REJECT",
                    "network": "udp",
                    "status": "blocked",
                    "latencyMs": null
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["accepted"], 3);

    // 2. Reject invalid diagnostic entries (active status, endedAt=0, bad network, IP in rule) + zh localization
    for bad_conn in [
        json!({
            "id": Uuid::new_v4().to_string(),
            "startedAt": now_ts - 1000,
            "endedAt": now_ts - 500,
            "domain": "example.com",
            "uploaded": 1,
            "downloaded": 1,
            "route": ["DIRECT"],
            "status": "active"
        }),
        json!({
            "id": Uuid::new_v4().to_string(),
            "startedAt": 0,
            "endedAt": 0,
            "domain": "example.com",
            "uploaded": 1,
            "downloaded": 1,
            "route": ["DIRECT"]
        }),
        json!({
            "id": Uuid::new_v4().to_string(),
            "startedAt": now_ts - 1000,
            "endedAt": now_ts - 500,
            "domain": "example.com",
            "uploaded": 1,
            "downloaded": 1,
            "route": ["DIRECT"],
            "network": "icmp"
        }),
        json!({
            "id": Uuid::new_v4().to_string(),
            "startedAt": now_ts - 1000,
            "endedAt": now_ts - 500,
            "domain": "example.com",
            "uploaded": 1,
            "downloaded": 1,
            "route": ["DIRECT"],
            "rule": "1.2.3.4"
        }),
    ] {
        let resp = srv
            .client
            .post(srv.http_url("/v1/diagnostics"))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::ACCEPT_LANGUAGE, "zh-CN")
            .json(&json!({ "connections": [bad_conn] }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err_json: Value = resp.json().await.unwrap();
        assert!(
            !err_json["error"].as_str().unwrap().is_empty(),
            "localized error must be non-empty"
        );
    }

    // 3. Verify GET /admin/api/connections returns extended fields without faking legacy rows
    let (st, all_conns) = srv.admin_get("/admin/api/connections").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(all_conns["total"], 3);
    let rows = all_conns["connections"].as_array().unwrap();
    let legacy_row = rows
        .iter()
        .find(|r| r["domain"] == "legacy.example.com")
        .unwrap();
    assert!(legacy_row.get("rule").is_none());
    assert!(legacy_row.get("status").is_none());
    assert!(legacy_row.get("latencyMs").is_none());

    let api_row = rows
        .iter()
        .find(|r| r["domain"] == "api.example.com")
        .unwrap();
    assert_eq!(api_row["rule"], "DOMAIN-SUFFIX");
    assert_eq!(api_row["policy"], "Proxy");
    assert_eq!(api_row["outbound"], "HK-01");
    assert_eq!(api_row["network"], "tcp");
    assert_eq!(api_row["status"], "closed");
    assert_eq!(api_row["latencyMs"], 37);

    let blocked_row = rows
        .iter()
        .find(|r| r["domain"] == "ads.example.com")
        .unwrap();
    assert_eq!(blocked_row["status"], "blocked");
    assert_eq!(blocked_row["network"], "udp");
    assert!(blocked_row.get("latencyMs").is_none());

    // 4. Exact filtering on status, rule, policy, outbound, network (with & without route)
    let (st, f1) = srv
        .admin_get("/admin/api/connections?status=closed&network=tcp&rule=DOMAIN-SUFFIX&policy=Proxy&outbound=HK-01&route=HK-01")
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(f1["total"], 1);
    assert_eq!(f1["connections"][0]["domain"], "api.example.com");

    let (st, f2) = srv
        .admin_get("/admin/api/connections?status=blocked&network=udp")
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(f2["total"], 1);
    assert_eq!(f2["connections"][0]["domain"], "ads.example.com");

    // Shared UI dropdown filtering status=active returns 0 rows cleanly (200 OK)
    let (st, f_act) = srv.admin_get("/admin/api/connections?status=active").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(f_act["total"], 0);

    // Invalid query filter values return 400
    for bad_q in [
        "/admin/api/connections?network=icmp",
        "/admin/api/connections?status=invalid",
        "/admin/api/connections?rule=%0a",
    ] {
        let (st, _) = srv.admin_get(bad_q).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_q}");
    }
}

#[tokio::test]
async fn live_omits_flows_already_ended_in_history() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;
    let pw = hash_password("stale-pw-12345").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();

    let ended = Uuid::new_v4().to_string();
    let running = Uuid::new_v4().to_string();
    // The first is stale once its sample is stored, whatever spelling and fields it reports.
    let snapshot = json!({
        "type": "connections",
        "partial": false,
        "flows": [
            { "id": ended.to_uppercase(), "startedAt": 1, "domain": "a.example.com", "status": "active" },
            { "id": running, "startedAt": 2, "domain": "b.example.com" },
            { "id": "not-a-uuid", "startedAt": 3, "domain": "c.example.com" }
        ]
    });
    let devices = [
        ("alice@example.com", "dev-1"),
        ("alice@example.com", "dev-2"),
        ("bob@example.com", "dev-1"),
    ];
    let mut tokens = Vec::new();
    let mut sockets = Vec::new();
    for (email, device) in devices {
        let token = srv.login(email, "stale-pw-12345", device).await;
        let mut ws = srv.connect_ws(&token).await;
        send_ws_json(&mut ws, snapshot.clone()).await;
        tokens.push(token);
        sockets.push(ws);
    }
    sleep(Duration::from_millis(100)).await;

    let live = || async {
        let (st, body) = srv.admin_get("/admin/api/live").await;
        assert_eq!(st, StatusCode::OK);
        devices.map(|(email, device)| {
            let found = body["devices"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["email"] == email && d["deviceId"] == device)
                .expect("device listed");
            let flows = found["flows"].as_array().unwrap();
            flows
                .iter()
                .map(|f| f["domain"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
    };
    let all = ["a.example.com", "b.example.com", "c.example.com"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(live().await, [all.clone(), all.clone(), all.clone()]);

    let now_ts = dingo_server::store::now_ms();
    let resp = srv
        .client
        .post(srv.http_url("/v1/diagnostics"))
        .header(header::AUTHORIZATION, format!("Bearer {}", tokens[0]))
        .json(&json!({ "connections": [{
            "id": ended, "startedAt": now_ts - 2_000, "endedAt": now_ts - 1_000,
            "domain": "history.example.com", "uploaded": 1, "downloaded": 2, "route": []
        }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The same snapshot is still held by the hub; only this account's device loses the flow.
    assert_eq!(live().await, [all[1..].to_vec(), all.clone(), all]);
}

#[tokio::test]
async fn login_bounded_concurrency_and_per_account_throttling() {
    let srv = TestServer::start(
        None,
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig {
            max_concurrent: 1,
            max_in_flight: 2,
            max_failures_per_account: 3,
            failure_window: Duration::from_secs(30),
        },
    )
    .await;

    let pw = hash_password("good-pw-1234").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();

    // 1. Two failures followed by a success resets the counter
    for _ in 0..2 {
        let resp = srv
            .client
            .post(srv.http_url("/v1/login"))
            .json(&json!({"email": "alice@example.com", "password": "wrong", "deviceId": "dev-1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let _tok = srv.login("alice@example.com", "good-pw-1234", "dev-1").await;

    // 2. Three consecutive failures trigger 429 on 4th attempt (en + zh + Retry-After)
    for _ in 0..3 {
        let resp = srv
            .client
            .post(srv.http_url("/v1/login"))
            .json(&json!({"email": "alice@example.com", "password": "wrong", "deviceId": "dev-1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let resp_429 = srv
        .client
        .post(srv.http_url("/v1/login"))
        .header(header::ACCEPT_LANGUAGE, "zh-CN")
        .json(&json!({"email": "alice@example.com", "password": "good-pw-1234", "deviceId": "dev-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp_429.headers().contains_key(header::RETRY_AFTER));
    let body_429: Value = resp_429.json().await.unwrap();
    assert_eq!(body_429["error"], "登录尝试过于频繁，请稍后再试");

    // 3. Another account (Bob) is completely unaffected by Alice's throttle
    let _bob_tok = srv.login("bob@example.com", "good-pw-1234", "dev-b").await;

    // 4. Burst exceeding max_in_flight (2) rejects excess concurrent logins with 429 cleanly
    let mut futs = Vec::new();
    for i in 0..8 {
        let client = srv.client.clone();
        let url = srv.http_url("/v1/login");
        futs.push(tokio::spawn(async move {
            client
                .post(url)
                .json(&json!({
                    "email": "bob@example.com",
                    "password": "good-pw-1234",
                    "deviceId": format!("burst-{i}")
                }))
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut ok_count = 0usize;
    let mut limited_count = 0usize;
    for f in futs {
        match f.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::TOO_MANY_REQUESTS => limited_count += 1,
            other => panic!("unexpected status during login burst: {other}"),
        }
    }
    assert!(ok_count >= 1, "at least one login in burst must succeed");
    assert!(
        limited_count >= 1,
        "burst exceeding max_in_flight must return 429 for excess callers"
    );
}

#[tokio::test]
async fn ws_client_initiated_close_flushes_reply_and_cleans_up_session() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            max_connections: 1,
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;

    let pw = hash_password("ws-close-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    srv.store.create_user("bob@example.com", &pw).unwrap();
    let alice_tok = srv.login("alice@example.com", "ws-close-pw-123", "dev-close").await;
    let bob_tok = srv.login("bob@example.com", "ws-close-pw-123", "dev-bob").await;

    let wait_active = |expected: usize, msg: &'static str| {
        let realtime = srv.realtime.clone();
        async move {
            timeout(Duration::from_secs(2), async {
                while realtime.active_connection_count() != expected {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect(msg);
        }
    };

    // 1. Subscribe, receive published config.updated, ack config.applied, then close with 1000.
    let mut ws_alice = srv.connect_ws(&alice_tok).await;
    wait_active(1, "alice connection must register").await;

    let (st, _) = srv
        .admin_put(
            "/admin/api/config",
            json!({ "version": 0, "config": minimal_valid_config_json("close.example.com") }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, pub_resp) = srv
        .admin_post(
            "/admin/api/config/publish",
            json!({ "version": 1, "emails": ["alice@example.com"] }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub_resp["published"], 1);

    assert_eq!(
        recv_json_event(&mut ws_alice, Duration::from_secs(2)).await,
        json!({"type": "config.updated", "revision": 1})
    );
    send_ws_json(
        &mut ws_alice,
        json!({"type": "config.applied", "revision": 1}),
    )
    .await;

    ws_alice
        .send(WsMessage::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "client-done".into(),
        })))
        .await
        .expect("send client close frame");

    let reply = loop {
        let frame = timeout(Duration::from_secs(2), ws_alice.next())
            .await
            .expect("timed out waiting for server close reply")
            .expect("server closed TCP stream without sending close frame")
            .expect("expected clean close frame from server");
        match frame {
            WsMessage::Close(reply) => break reply,
            WsMessage::Ping(p) => {
                let _ = ws_alice.send(WsMessage::Pong(p)).await;
            }
            WsMessage::Pong(_) => {}
            other => panic!("unexpected frame while awaiting close reply: {other:?}"),
        }
    };
    let reply = reply.expect("expected echoed CloseFrame payload");
    assert_eq!(reply.code, CloseCode::Normal);
    assert_eq!(reply.reason.as_str(), "client-done");

    assert_eq!(srv.realtime.active_connection_count(), 0);
    let (st, live) = srv.admin_get("/admin/api/live?watch=0").await;
    assert_eq!(st, StatusCode::OK);
    let alice_dev = live["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-close")
        .expect("alice device present");
    assert_eq!(alice_dev["online"], false);
    assert_eq!(alice_dev["state"], "disconnected");
    assert_eq!(alice_dev["revision"], 1);
    assert_eq!(alice_dev["applyStatus"], "offline");

    // 2. Peer sends Close and never reads or drops its socket: server must still clean up promptly.
    let mut ws_bob = srv.connect_ws(&bob_tok).await;
    wait_active(1, "bob connection must register").await;
    ws_bob
        .send(WsMessage::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "no-read".into(),
        })))
        .await
        .expect("send close frame without reading reply");

    wait_active(
        0,
        "session must be cleaned up even when peer does not read close reply",
    )
    .await;

    // Capacity = 1 slot is freed while ws_bob remains open and unread.
    let mut ws_alice2 = srv.connect_ws(&alice_tok).await;
    wait_active(1, "alice reconnect must register").await;

    let (st, live2) = srv.admin_get("/admin/api/live?watch=0").await;
    assert_eq!(st, StatusCode::OK);
    let bob_dev = live2["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["deviceId"] == "dev-bob")
        .expect("bob device present");
    assert_eq!(bob_dev["online"], false);
    assert_eq!(bob_dev["state"], "disconnected");

    drop(ws_bob);
    let _ = ws_alice2.close(None).await;
}

#[tokio::test]
async fn runtime_logs_upload_debug_window_filters_and_old_client_compat() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig::default(),
        LoginLimiterConfig::default(),
    )
    .await;
    let email = "logs@example.com";
    let device = "device-logs-0001";
    srv.store
        .create_user(email, &hash_password("password123").unwrap())
        .unwrap();
    let token = srv.login(email, "password123", device).await;
    let heartbeat = json!({"type": "heartbeat", "revision": 0, "state": "disconnected"});

    // A client that does not declare `logs` never receives the new message type.
    let mut old = srv.connect_ws(&token).await;
    send_ws_json(&mut old, heartbeat.clone()).await;
    assert_no_json_event(&mut old, Duration::from_millis(200)).await;
    let debug = json!({"email": email, "deviceId": device, "enabled": true});
    let (status, body) = srv.admin_post("/admin/api/logs/debug", debug.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["delivered"], false);
    assert_no_json_event(&mut old, Duration::from_millis(200)).await;
    let status_path = format!("/admin/api/logs/debug?email={email}&deviceId={device}");
    let (status, body) = srv.admin_get(&status_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["delivered"], false);
    drop(old);

    let mut ws = srv.connect_ws(&token).await;
    let mut declaring = heartbeat;
    declaring["logs"] = json!(true);
    send_ws_json(&mut ws, declaring).await;
    let config = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(config["type"], "logs.config");
    let remaining = config["debugMs"].as_u64().unwrap();
    assert!(remaining > 590_000 && remaining <= 600_000, "{remaining}");
    let (_, body) = srv.admin_get(&status_path).await;
    assert_eq!(body["delivered"], true);
    let left = body["remainingMs"].as_u64().unwrap();
    assert!(left > 590_000 && left <= remaining, "{left}");
    assert!(body["expiresAt"].as_i64().unwrap() > dingo_server::store::now_ms());

    let at = dingo_server::store::now_ms();
    let entry = |at: i64, level: &str, module: &str, code: &str| {
        json!({"at": at, "level": level, "module": module, "code": code, "count": 2,
               "error": "Bearer secret-token"})
    };
    let upload = json!({"type": "logs", "entries": [
        entry(at - 2, "error", "config", "apply_failed"),
        entry(at - 1, "warn", "connection", "control_connect_failed"),
        entry(at, "debug", "connection", "control_connected"),
        entry(at, "info", "connection", "control_connected"),
        entry(at, "error", "system", "syslog"),
        "raw text",
    ]});
    send_ws_json(&mut ws, upload.clone()).await;
    send_ws_json(&mut ws, upload).await;

    let path = format!("/admin/api/logs?email={email}&deviceId={device}");
    let mut body = json!({});
    for _ in 0..100 {
        body = srv.admin_get(&path).await.1;
        if body["logs"][0]["count"] == 4 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(body["total"], 3, "{body}");
    assert_eq!(
        body["logs"][0],
        json!({"email": email, "deviceId": device, "at": at, "level": "debug",
               "module": "connection", "code": "control_connected", "count": 4})
    );
    assert!(!body.to_string().contains("secret-token"));

    let (_, page) = srv
        .admin_get(&format!("{path}&limit=1&offset=1&from={}&to={at}", at - 2))
        .await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["logs"][0]["code"], "control_connect_failed");
    let (_, errors) = srv
        .admin_get("/admin/api/logs?level=error&module=config")
        .await;
    assert_eq!(errors["total"], 1);
    for bad in ["level=info", "module=system", "limit=0", "from=2&to=1"] {
        let (status, _) = srv.admin_get(&format!("/admin/api/logs?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    // Turning debug off reaches the live client and stops debug storage.
    let mut off = debug.clone();
    off["enabled"] = json!(false);
    let (_, reply) = srv.admin_post("/admin/api/logs/debug", off).await;
    assert_eq!(reply["delivered"], true);
    assert_eq!(
        recv_json_event(&mut ws, Duration::from_secs(2)).await,
        json!({"type": "logs.config", "debugMs": 0})
    );
    send_ws_json(
        &mut ws,
        json!({"type": "logs", "entries": [
            entry(at, "debug", "config", "applied"),
            entry(at, "error", "tunnel", "start_failed"),
        ]}),
    )
    .await;
    for _ in 0..100 {
        body = srv.admin_get(&path).await.1;
        if body["total"] == 4 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(body["total"], 4);
    assert!(!body.to_string().contains("\"applied\""));
    let (_, body) = srv.admin_get(&status_path).await;
    assert_eq!(
        body,
        json!({"email": email, "deviceId": device, "enabled": false, "delivered": true,
            "sessionGeneration": body["sessionGeneration"]})
    );

    // A window never survives the login it was opened for: not sign-out, not a new login.
    let (_, _) = srv.admin_post("/admin/api/logs/debug", debug.clone()).await;
    let (_, body) = srv.admin_get(&status_path).await;
    let generation = body["sessionGeneration"].as_i64().unwrap();
    let _ = ws.close(None).await;
    let token = srv.login(email, "password123", device).await;
    let (_, body) = srv.admin_get(&status_path).await;
    // A new sign-in is told apart without any revocation having been observed.
    assert!(body["sessionGeneration"].as_i64().unwrap() > generation);
    assert_eq!(body["enabled"], false);
    assert_eq!(body["delivered"], false);
    let mut ws = srv.connect_ws(&token).await;
    send_ws_json(
        &mut ws,
        json!({"type": "heartbeat", "revision": 0, "state": "disconnected", "logs": true}),
    )
    .await;
    assert_eq!(
        recv_json_event(&mut ws, Duration::from_secs(2)).await,
        json!({"type": "logs.config", "debugMs": 0})
    );
    let revoke = json!({"email": email, "deviceId": device});
    let (status, _) = srv.admin_post("/admin/api/devices/revoke", revoke).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = srv.admin_get(&status_path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = srv.admin_post("/admin/api/logs/debug", debug.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let resp = srv
        .client
        .get(srv.http_url(&status_path))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let unknown = json!({"email": email, "deviceId": "device-unknown-9", "enabled": true});
    let (status, _) = srv.admin_post("/admin/api/logs/debug", unknown).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let resp = srv
        .client
        .get(srv.http_url("/admin/api/logs"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Seven-day retention.
    let later = at + dingo_server::store::RUNTIME_LOG_RETENTION_MS + 1;
    assert_eq!(srv.store.prune_expired_runtime_logs(later).unwrap(), 4);
}

/// A logged-in device whose first heartbeat has reached the hub.
async fn probe_device(srv: &TestServer, device_id: &str, capable: bool, state: &str) -> ClientWs {
    let token = srv.login("probe@example.com", "probe-pw-123", device_id).await;
    let mut ws = srv.connect_ws(&token).await;
    let ev = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(ev["type"], "config.updated");
    let mut heartbeat = json!({"type": "heartbeat", "revision": ev["revision"], "state": state});
    if capable {
        heartbeat["capabilities"] = json!(["probe"]);
    }
    send_ws_json(&mut ws, heartbeat).await;
    for _ in 0..200 {
        let (_, live) = srv.admin_get("/admin/api/live").await;
        if live["devices"].as_array().is_some_and(|devices| {
            devices.iter().any(|d| {
                d["deviceId"] == device_id && d["online"] == true && d["state"] == state
            })
        }) {
            return ws;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("the heartbeat of {device_id} never reached the hub");
}

async fn probe(srv: &TestServer, device_id: &str, kind: &str, node: Option<&str>) -> (StatusCode, Value) {
    let mut body = json!({"email": "probe@example.com", "deviceId": device_id, "kind": kind});
    if let Some(node) = node {
        body["node"] = json!(node);
    }
    srv.admin_post("/admin/api/diagnostics", body).await
}

#[tokio::test]
async fn admin_probe_targets_one_current_session_and_separates_failures() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            db_poll_interval: Duration::from_secs(30),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;
    let pw = hash_password("probe-pw-123").unwrap();
    srv.store.create_user("probe@example.com", &pw).unwrap();
    let yaml = "proxies:\n  - {name: HK 1, type: ss}\nrules:\n  - MATCH,DIRECT\n";
    srv.store.set_profile("probe@example.com", yaml).unwrap();

    // A probe reaches only the addressed device, and only listed fields come back.
    let mut ws = probe_device(&srv, "dev-a", true, "connected").await;
    let mut other = probe_device(&srv, "dev-b", true, "connected").await;
    let answer = async {
        let command = recv_json_event(&mut ws, Duration::from_secs(2)).await;
        assert_eq!(command["type"], "probe");
        assert_eq!(command["kind"], "node");
        assert_eq!(command["node"], "HK 1");
        assert_eq!(command["revision"], 1);
        // Heartbeats keep flowing while the admin request waits, and it stays exclusive.
        send_ws_json(&mut ws, json!({"type": "heartbeat", "revision": 1, "state": "connected",
            "capabilities": ["probe"]})).await;
        let (status, busy) = probe(&srv, "dev-a", "dns", None).await;
        assert_eq!((status, &busy["code"]), (StatusCode::CONFLICT, &json!("probe_busy")));
        send_ws_json(&mut other, json!({"type": "probe.result", "id": command["id"],
            "results": [{"ok": false}]})).await;
        send_ws_json(&mut ws, json!({"type": "probe.result", "id": command["id"], "results": [
            {"node": "HK 1", "ok": true, "latencyMs": 31, "checkedAt": 5, "server": "10.0.0.1",
             "reason": "Get https://u:p@host failed"}
        ]})).await;
        command["id"].clone()
    };
    let ((status, body), id) = tokio::join!(probe(&srv, "dev-a", "node", Some("HK 1")), answer);
    assert_eq!(status, StatusCode::OK, "{body}");
    let generation = body["sessionGeneration"].clone();
    assert!(generation.as_i64().is_some_and(|n| n > 0), "{body}");
    assert_eq!(
        body,
        json!({"id": id, "sessionGeneration": generation,
            "results": [{"node": "HK 1", "ok": true, "latencyMs": 31, "checkedAt": 5}]})
    );
    let (status, limited) = probe(&srv, "dev-a", "dns", None).await;
    assert_eq!((status, &limited["code"]), (StatusCode::TOO_MANY_REQUESTS, &json!("rate_limited")));

    for (kind, node, code) in [
        ("node", Some("Unpublished"), "unknown_node"),
        ("node", None, "invalid_request"),
        ("dns", Some("HK 1"), "invalid_request"),
    ] {
        let (status, body) = probe(&srv, "dev-b", kind, node).await;
        assert_eq!((status, &body["code"]), (StatusCode::BAD_REQUEST, &json!(code)));
    }
    let (status, _) = probe(&srv, "dev-b", "shell", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = probe(&srv, "dev-missing", "dns", None).await;
    assert_eq!((status, &body["code"]), (StatusCode::NOT_FOUND, &json!("device_not_found")));

    let _offline = srv.login("probe@example.com", "probe-pw-123", "dev-off").await;
    let _legacy = probe_device(&srv, "dev-old", false, "connected").await;
    let _idle = probe_device(&srv, "dev-idle", true, "disconnected").await;
    for (device, status, code) in [
        ("dev-off", StatusCode::CONFLICT, "device_offline"),
        ("dev-old", StatusCode::UNPROCESSABLE_ENTITY, "unsupported_client"),
        ("dev-idle", StatusCode::CONFLICT, "tunnel_inactive"),
    ] {
        let (got, body) = probe(&srv, device, "health", None).await;
        assert_eq!((got, &body["code"]), (status, &json!(code)));
        assert!(body["sessionGeneration"].is_i64(), "{body}");
    }

    let mut failing = probe_device(&srv, "dev-fail", true, "connected").await;
    let answer = async {
        let command = recv_json_event(&mut failing, Duration::from_secs(2)).await;
        send_ws_json(&mut failing, json!({"type": "probe.result", "id": command["id"],
            "error": "anything else"})).await;
    };
    let ((status, body), ()) = tokio::join!(probe(&srv, "dev-fail", "current", None), answer);
    assert_eq!((status, &body["code"]), (StatusCode::BAD_GATEWAY, &json!("probe_failed")));

    // A replaced connection never answers for the old one.
    let mut first = probe_device(&srv, "dev-swap", true, "connected").await;
    let replace = async {
        recv_json_event(&mut first, Duration::from_secs(2)).await;
        probe_device(&srv, "dev-swap", true, "connected").await
    };
    let ((status, body), _second) = tokio::join!(probe(&srv, "dev-swap", "dns", None), replace);
    assert_eq!((status, &body["code"]), (StatusCode::CONFLICT, &json!("session_changed")));
    // Which sign-in is current is unclear then, so none is named.
    assert_eq!(body.get("sessionGeneration"), None);

    // A configuration published mid-probe, even by another process, discards the result.
    let mut stale = probe_device(&srv, "dev-rev", true, "connected").await;
    let publish = async {
        let command = recv_json_event(&mut stale, Duration::from_secs(2)).await;
        srv.store.set_profile("probe@example.com", &format!("{yaml}# 2\n")).unwrap();
        send_ws_json(&mut stale, json!({"type": "probe.result", "id": command["id"], "results": []})).await;
    };
    let ((status, body), ()) = tokio::join!(probe(&srv, "dev-rev", "dns", None), publish);
    assert_eq!((status, &body["code"]), (StatusCode::CONFLICT, &json!("revision_mismatch")));
}

/// Apart from the test above: only here does nothing have to finish within the short timeout.
#[tokio::test]
async fn a_silent_device_times_out_and_its_late_answer_is_dropped() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            db_poll_interval: Duration::from_secs(30),
            probe_timeout: Some(Duration::from_millis(100)),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;
    let pw = hash_password("probe-pw-123").unwrap();
    srv.store.create_user("probe@example.com", &pw).unwrap();
    srv.store
        .set_profile("probe@example.com", "rules:\n  - MATCH,DIRECT\n")
        .unwrap();
    let mut ws = probe_device(&srv, "dev-silent", true, "connected").await;
    let ((status, body), command) = tokio::join!(
        probe(&srv, "dev-silent", "all", None),
        recv_json_event(&mut ws, Duration::from_secs(2))
    );
    assert_eq!((status, &body["code"]), (StatusCode::GATEWAY_TIMEOUT, &json!("probe_timeout")));
    // The late answer does not close the socket.
    send_ws_json(&mut ws, json!({"type": "probe.result", "id": command["id"], "results": []})).await;
    assert_no_json_event(&mut ws, Duration::from_millis(100)).await;
}

#[tokio::test]
async fn logs_and_probe_negotiate_independently_on_one_socket() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            db_poll_interval: Duration::from_secs(30),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;
    let pw = hash_password("probe-pw-123").unwrap();
    srv.store.create_user("probe@example.com", &pw).unwrap();
    srv.store
        .set_profile("probe@example.com", "rules:\n  - MATCH,DIRECT\n")
        .unwrap();
    let upload = |code: &str| {
        json!({"type": "logs", "entries": [{"at": dingo_server::store::now_ms(),
            "level": "error", "module": "tunnel", "code": code, "count": 1}]})
    };
    let stored = |device: &'static str, total: u64| {
        let srv = &srv;
        async move {
            let path = format!("/admin/api/logs?email=probe@example.com&deviceId={device}");
            for _ in 0..100 {
                if srv.admin_get(&path).await.1["total"] == total {
                    return;
                }
                sleep(Duration::from_millis(20)).await;
            }
            panic!("{device} never stored {total} log entries");
        }
    };

    // Both declared: a log upload is accepted while a probe is still pending.
    let token = srv
        .login("probe@example.com", "probe-pw-123", "dev-both-01")
        .await;
    let mut ws = srv.connect_ws(&token).await;
    let ev = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    let heartbeat = json!({"type": "heartbeat", "revision": ev["revision"], "state": "connected",
        "logs": true, "capabilities": ["probe"]});
    send_ws_json(&mut ws, heartbeat.clone()).await;
    let config = recv_json_event(&mut ws, Duration::from_secs(2)).await;
    assert_eq!(config["type"], "logs.config");
    let answer = async {
        let command = recv_json_event(&mut ws, Duration::from_secs(2)).await;
        assert_eq!(command["type"], "probe");
        send_ws_json(&mut ws, upload("start_failed")).await;
        stored("dev-both-01", 1).await;
        // Repeating the declaration does not resend `logs.config`.
        send_ws_json(&mut ws, heartbeat.clone()).await;
        send_ws_json(&mut ws, json!({"type": "probe.result", "id": command["id"],
            "results": [{"ok": true}]}))
        .await;
    };
    let ((status, body), ()) = tokio::join!(probe(&srv, "dev-both-01", "dns", None), answer);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_no_json_event(&mut ws, Duration::from_millis(100)).await;

    // Logs only: no probe is sent to it, and uploads still work.
    let token = srv
        .login("probe@example.com", "probe-pw-123", "dev-logs-01")
        .await;
    let mut logs_only = srv.connect_ws(&token).await;
    let _ = recv_json_event(&mut logs_only, Duration::from_secs(2)).await;
    let mut declaring = heartbeat.clone();
    declaring.as_object_mut().unwrap().remove("capabilities");
    send_ws_json(&mut logs_only, declaring).await;
    let config = recv_json_event(&mut logs_only, Duration::from_secs(2)).await;
    assert_eq!(config["type"], "logs.config");
    let (status, body) = probe(&srv, "dev-logs-01", "dns", None).await;
    assert_eq!(
        (status, &body["code"]),
        (StatusCode::UNPROCESSABLE_ENTITY, &json!("unsupported_client"))
    );
    send_ws_json(&mut logs_only, upload("config_expired")).await;
    stored("dev-logs-01", 1).await;

    // Probe only: answers probes and never sees `logs.config`.
    let mut probe_only = probe_device(&srv, "dev-probe-01", true, "connected").await;
    let answer = async {
        let command = recv_json_event(&mut probe_only, Duration::from_secs(2)).await;
        assert_eq!(command["type"], "probe");
        send_ws_json(&mut probe_only, json!({"type": "probe.result", "id": command["id"],
            "results": []}))
        .await;
    };
    let ((status, body), ()) = tokio::join!(probe(&srv, "dev-probe-01", "dns", None), answer);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_no_json_event(&mut probe_only, Duration::from_millis(100)).await;
}

/// A stalled database write must not hold up the socket, only the next access check.
#[tokio::test(flavor = "multi_thread")]
async fn ws_stays_responsive_while_the_database_is_blocked() {
    let srv = TestServer::start(
        Some(TEST_ADMIN_TOKEN),
        None,
        RealtimeConfig {
            db_poll_interval: Duration::from_millis(50),
            ..Default::default()
        },
        LoginLimiterConfig::default(),
    )
    .await;
    let pw = hash_password("stall-pw-123").unwrap();
    srv.store.create_user("alice@example.com", &pw).unwrap();
    let token = srv.login("alice@example.com", "stall-pw-123", "dev-a").await;
    let mut ws = srv.connect_ws(&token).await;
    // An answered ping means the connection is past its initial profile read.
    ws.send(WsMessage::Ping(vec![255].into())).await.unwrap();
    let ready = timeout(Duration::from_secs(5), ws.next()).await.unwrap();
    assert_eq!(ready.unwrap().unwrap(), WsMessage::Pong(vec![255].into()));

    // Another process holds SQLite's write lock, so this write waits on it with the store locked.
    let blocker = rusqlite::Connection::open(srv.store.db_path()).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let store = srv.store.clone();
    let write = tokio::task::spawn_blocking(move || store.create_user("bob@example.com", "$stub"));
    sleep(Duration::from_millis(300)).await;

    for i in 0..5u8 {
        ws.send(WsMessage::Ping(vec![i].into())).await.unwrap();
        let reply = timeout(Duration::from_secs(1), ws.next())
            .await
            .expect("ping waited for the database")
            .unwrap()
            .unwrap();
        assert_eq!(reply, WsMessage::Pong(vec![i].into()));
        sleep(Duration::from_millis(60)).await;
    }
    assert!(!write.is_finished(), "the database must still be blocked");

    blocker.execute_batch("ROLLBACK").unwrap();
    write.await.unwrap().unwrap();

    // Checks resume, so a revocation made outside this process still closes the socket.
    srv.store
        .revoke_device("dev-a", Some("alice@example.com"))
        .unwrap();
    assert_eq!(
        recv_json_event(&mut ws, Duration::from_secs(2)).await,
        json!({"type": "session.revoked"})
    );
    assert_ws_closes(&mut ws, Duration::from_secs(2)).await;
}
