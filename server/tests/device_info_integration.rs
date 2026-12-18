use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, StatusCode};
use futures_util::{SinkExt, StreamExt};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as WsHeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use dingo_server::api::{build_router, AppState, LoginLimiter, LoginLimiterConfig, LoginResponse};
use dingo_server::crypto::{
    hash_password, hash_session_token, AdminTokenVerifier, ProfileSigner,
};
use dingo_server::realtime::{RealtimeConfig, RealtimeHub};
use dingo_server::store::{
    DeviceInfo, DeviceInfoWriteOutcome, Store, SIGNING_KEY_FILENAME,
};

const TEST_ADMIN_TOKEN: &str = "dingo-devinfo-admin-token-0123456789abcdef0123456789";

type ClientWs = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct TestServer {
    _dir: TempDir,
    addr: SocketAddr,
    store: Store,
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
    async fn start(db_poll_interval: Duration) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Store::open_in_dir(dir.path()).expect("open store");
        let (signer, _) =
            ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).expect("signer");
        let signer = Arc::new(signer);
        let realtime = Arc::new(RealtimeHub::new(RealtimeConfig {
            db_poll_interval,
            ..Default::default()
        }));
        let login_limiter = Arc::new(LoginLimiter::new(LoginLimiterConfig {
            max_failures_per_account: 100,
            ..Default::default()
        }));
        let verifier =
            Arc::new(AdminTokenVerifier::from_token(TEST_ADMIN_TOKEN).expect("valid admin token"));

        let state = AppState::new(store.clone(), signer, 3600, Some(verifier))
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

    async fn login_raw(&self, body: Value) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.http_url("/v1/login"))
            .json(&body)
            .send()
            .await
            .expect("login request");
        let status = resp.status();
        let val = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        (status, val)
    }

    async fn login_token(&self, body: Value) -> String {
        let (status, val) = self.login_raw(body).await;
        assert_eq!(status, StatusCode::OK, "login failed: {val}");
        serde_json::from_value::<LoginResponse>(val)
            .expect("login response json")
            .token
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

    async fn find_device(&self, email: &str, device_id: &str) -> Value {
        let (status, body) = self.admin_get("/admin/api/devices").await;
        assert_eq!(status, StatusCode::OK);
        body["devices"]
            .as_array()
            .expect("devices array")
            .iter()
            .find(|d| d["email"] == email && d["deviceId"] == device_id)
            .cloned()
            .unwrap_or_else(|| panic!("device ({email}, {device_id}) not found in {body}"))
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

fn raw_conn(store: &Store) -> Connection {
    Connection::open(store.db_path()).expect("open raw sqlite connection")
}

fn read_device_info_updated_at(store: &Store, user_id: i64, device_id: &str) -> Option<i64> {
    let conn = raw_conn(store);
    conn.query_row(
        "SELECT updated_at_ms FROM device_info WHERE user_id = ?1 AND device_id = ?2",
        params![user_id, device_id],
        |row| row.get(0),
    )
    .ok()
}

async fn send_ws_json(ws: &mut ClientWs, val: &Value) {
    ws.send(WsMessage::Text(val.to_string().into()))
        .await
        .expect("send ws json");
}

/// Wait until a live snapshot reflects `expected_uploaded` for `(email, device_id)`.
async fn wait_for_live_uploaded(
    srv: &TestServer,
    email: &str,
    device_id: &str,
    expected_uploaded: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (status, body) = srv.admin_get("/admin/api/live").await;
        if status == StatusCode::OK {
            if let Some(dev) = body["devices"]
                .as_array()
                .and_then(|arr| arr.iter().find(|d| d["email"] == email && d["deviceId"] == device_id))
            {
                if dev["uploaded"].as_u64() == Some(expected_uploaded) {
                    return;
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for live uploaded={expected_uploaded} on ({email}, {device_id})"
        );
        sleep(Duration::from_millis(15)).await;
    }
}

/// Wait for a specific `config.updated` revision frame (used as a sequential processing barrier).
async fn wait_for_config_updated(ws: &mut ClientWs, expected_rev: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for config.updated revision={expected_rev}"
        );
        match timeout(remaining, ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(txt)))) => {
                let val: Value = serde_json::from_str(&txt).expect("valid server json");
                if val["type"] == "config.updated" && val["revision"].as_u64() == Some(expected_rev)
                {
                    return;
                }
            }
            Ok(Some(Ok(WsMessage::Ping(p)))) => {
                let _ = ws.send(WsMessage::Pong(p)).await;
            }
            Ok(Some(Ok(WsMessage::Pong(_)))) => {}
            other => panic!("unexpected ws message while waiting for barrier: {other:?}"),
        }
    }
}

#[test]
fn migration_from_v2_schema_adds_device_info_and_preserves_legacy_devices() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("dingo.db");

    let active_hash = hash_session_token("legacy-active-token");
    let revoked_hash = hash_session_token("legacy-revoked-token");

    // Create a v2 schema without the `device_info` table.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE profiles (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL CHECK (revision >= 1),
                yaml TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at_ms INTEGER NOT NULL,
                last_seen_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER
            );
            CREATE TABLE reports (
                report_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                started_at_ms INTEGER NOT NULL,
                ended_at_ms INTEGER NOT NULL,
                uploaded_bytes INTEGER NOT NULL,
                downloaded_bytes INTEGER NOT NULL,
                received_at_ms INTEGER NOT NULL
            );
            CREATE TABLE diagnostic_connections (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                sample_id TEXT NOT NULL,
                started_at_ms INTEGER NOT NULL,
                ended_at_ms INTEGER NOT NULL,
                domain TEXT NOT NULL,
                uploaded_bytes INTEGER NOT NULL,
                downloaded_bytes INTEGER NOT NULL,
                route_json TEXT NOT NULL,
                received_at_ms INTEGER NOT NULL,
                rule TEXT,
                policy TEXT,
                outbound TEXT,
                network TEXT,
                status TEXT,
                latency_ms INTEGER,
                PRIMARY KEY (user_id, device_id, sample_id)
            );
            CREATE TABLE config_draft (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL CHECK (version >= 1),
                draft_json TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            PRAGMA user_version = 2;",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO users (id, email, password_hash, disabled, created_at_ms, updated_at_ms)
             VALUES (1, 'legacy@example.com', '$argon2id$stub', 0, 100, 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sessions (id, user_id, device_id, token_hash, created_at_ms, last_seen_at_ms, revoked_at_ms)
             VALUES (10, 1, 'old-active', ?1, 100, 200, NULL),
                    (11, 1, 'old-revoked', ?2, 100, 150, 180)",
            params![active_hash, revoked_hash],
        )
        .unwrap();
    }

    let store = Store::open(&db_path).expect("migrate v2 DB");
    let version: i64 = raw_conn(&store)
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 3);

    // Re-opening is idempotent.
    let store = Store::open(&db_path).expect("re-open migrated DB");

    let rows = store.list_admin_devices(None).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].device_id, "old-active");
    assert!(!rows[0].revoked);
    assert_eq!(rows[0].device_info, None);
    assert_eq!(rows[1].device_id, "old-revoked");
    assert!(rows[1].revoked);
    assert_eq!(rows[1].device_info, None);

    // Existing active session can populate device_info without re-login.
    let info = DeviceInfo {
        name: Some("Legacy Mac".into()),
        os: Some("macOS".into()),
        ..Default::default()
    };
    let outcome = store
        .upsert_device_info_for_session(10, 1, "old-active", &info)
        .unwrap();
    assert_eq!(outcome, DeviceInfoWriteOutcome::Updated(info.clone()));

    // Corrupt row in DB degrades safely to None.
    raw_conn(&store)
        .execute(
            "INSERT INTO device_info (user_id, device_id, info_json, updated_at_ms)
             VALUES (1, 'old-revoked', '{not-json', 999)",
            [],
        )
        .unwrap();
    let rows = store.list_admin_devices(None).unwrap();
    let active = rows.iter().find(|r| r.device_id == "old-active").unwrap();
    let revoked = rows.iter().find(|r| r.device_id == "old-revoked").unwrap();
    assert_eq!(active.device_info, Some(info));
    assert_eq!(revoked.device_info, None);

    // Deleting user cascades to device_info.
    let conn = raw_conn(&store);
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute("DELETE FROM users WHERE id = 1", []).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM device_info", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn login_device_info_sanitization_limits_and_compat() {
    let srv = TestServer::start(Duration::from_secs(60)).await;
    let pw_hash = hash_password("correct-horse-battery").unwrap();
    let alice = srv.store.create_user("alice@example.com", &pw_hash).unwrap();

    // 1. Legacy client without deviceInfo -> 200 OK, deviceInfo omitted in /admin/api/devices.
    srv.login_token(json!({
        "email": "alice@example.com",
        "password": "correct-horse-battery",
        "deviceId": "dev-legacy"
    }))
    .await;
    let legacy = srv.find_device("alice@example.com", "dev-legacy").await;
    assert!(
        legacy.get("deviceInfo").is_none(),
        "expected no deviceInfo key: {legacy}"
    );

    // 2. Full valid deviceInfo at exact character boundaries (including multibyte Unicode).
    let name_128 = "机".repeat(128);
    let model_128 = "M".repeat(128);
    let field_64 = "a".repeat(64);
    srv.login_token(json!({
        "email": "alice@example.com",
        "password": "correct-horse-battery",
        "deviceId": "dev-exact",
        "deviceInfo": {
            "name": format!("  {name_128}  "),
            "model": model_128,
            "modelId": field_64,
            "os": field_64,
            "osVersion": field_64,
            "arch": field_64,
            "appVersion": field_64,
            "unknownKey": "should-be-ignored"
        }
    }))
    .await;
    let exact = srv.find_device("alice@example.com", "dev-exact").await;
    assert_eq!(
        exact["deviceInfo"],
        json!({
            "name": name_128,
            "model": model_128,
            "modelId": field_64,
            "os": field_64,
            "osVersion": field_64,
            "arch": field_64,
            "appVersion": field_64,
        })
    );

    // 3. Overlong and invalid fields are ignored without failing login or wiping existing valid fields.
    srv.login_token(json!({
        "email": "alice@example.com",
        "password": "correct-horse-battery",
        "deviceId": "dev-exact",
        "deviceInfo": {
            "name": "x".repeat(129),
            "model": 42,
            "modelId": "b".repeat(65),
            "os": "mac\nOS",
            "osVersion": "15\u{202e}.0",
            "arch": "   ",
            "appVersion": true
        }
    }))
    .await;
    let after_invalid = srv.find_device("alice@example.com", "dev-exact").await;
    assert_eq!(after_invalid["deviceInfo"], exact["deviceInfo"]);

    // 4. Non-object top-level deviceInfo never fails login and does not wipe existing fields.
    for bad in [json!("str"), json!(123), json!([]), json!(true), json!(null), json!({})] {
        srv.login_token(json!({
            "email": "alice@example.com",
            "password": "correct-horse-battery",
            "deviceId": "dev-exact",
            "deviceInfo": bad
        }))
        .await;
    }
    let after_bad_shapes = srv.find_device("alice@example.com", "dev-exact").await;
    assert_eq!(after_bad_shapes["deviceInfo"], exact["deviceInfo"]);

    // 5. Partial valid update merges with existing fields.
    srv.login_token(json!({
        "email": "alice@example.com",
        "password": "correct-horse-battery",
        "deviceId": "dev-exact",
        "deviceInfo": {
            "appVersion": "2.0.0",
            "os": "bad\0os"
        }
    }))
    .await;
    let merged = srv.find_device("alice@example.com", "dev-exact").await;
    assert_eq!(merged["deviceInfo"]["appVersion"], "2.0.0");
    assert_eq!(merged["deviceInfo"]["os"], field_64);
    assert_eq!(merged["deviceInfo"]["name"], name_128);

    // 6. All-invalid deviceInfo on a brand new device creates no device_info row.
    srv.login_token(json!({
        "email": "alice@example.com",
        "password": "correct-horse-battery",
        "deviceId": "dev-all-bad",
        "deviceInfo": {
            "name": "bad\x00name",
            "model": "m".repeat(129),
            "os": ["macOS"]
        }
    }))
    .await;
    let all_bad = srv.find_device("alice@example.com", "dev-all-bad").await;
    assert!(all_bad.get("deviceInfo").is_none());
    assert_eq!(read_device_info_updated_at(&srv.store, alice.id, "dev-all-bad"), None);

    // 7. Failed logins (wrong password, disabled user) never write or overwrite deviceInfo.
    let (status, _) = srv
        .login_raw(json!({
            "email": "alice@example.com",
            "password": "wrong-password",
            "deviceId": "dev-exact",
            "deviceInfo": { "name": "Attacker" }
        }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        srv.find_device("alice@example.com", "dev-exact").await["deviceInfo"]["name"],
        name_128
    );

    srv.store.set_user_disabled("alice@example.com", true).unwrap();
    let (status, _) = srv
        .login_raw(json!({
            "email": "alice@example.com",
            "password": "correct-horse-battery",
            "deviceId": "dev-exact",
            "deviceInfo": { "name": "DisabledWrite" }
        }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        srv.find_device("alice@example.com", "dev-exact").await["deviceInfo"]["name"],
        name_128
    );
}

#[tokio::test]
async fn ws_heartbeat_device_info_dedup_isolation_visibility_and_stale_guard() {
    // Use a long db_poll_interval so out-of-process revocation stays un-polled while testing stale write-back.
    let srv = TestServer::start(Duration::from_secs(60)).await;
    let pw_hash = hash_password("secret-pass-123").unwrap();
    let alice = srv.store.create_user("alice@example.com", &pw_hash).unwrap();
    let bob = srv.store.create_user("bob@example.com", &pw_hash).unwrap();

    // Seed a profile so we can push config.updated as a sequential barrier if needed.
    srv.store
        .set_profile("alice@example.com", "proxies: []\n")
        .unwrap();

    // 1. Existing session logged in WITHOUT deviceInfo populates it via first WS heartbeat (no re-login).
    let alice_tok = srv
        .login_token(json!({
            "email": "alice@example.com",
            "password": "secret-pass-123",
            "deviceId": "shared-dev"
        }))
        .await;
    assert!(
        srv.find_device("alice@example.com", "shared-dev")
            .await
            .get("deviceInfo")
            .is_none()
    );

    let mut ws = srv.connect_ws(&alice_tok).await;
    wait_for_config_updated(&mut ws, 1).await;

    let initial_info = json!({
        "name": "Alice MacBook",
        "model": "MacBook Pro",
        "modelId": "Mac15,3",
        "os": "macOS",
        "osVersion": "15.2",
        "arch": "arm64",
        "appVersion": "1.4.3",
        "deviceId": "other-dev",
        "userId": bob.id
    });
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 100,
            "downloaded": 200,
            "activeTcp": 2,
            "deviceInfo": initial_info
        }),
    )
    .await;
    // Wait until a subsequent heartbeat is reflected (since heartbeat #1 awaits DB upsert before #2 is read).
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 101,
            "downloaded": 200,
            "activeTcp": 2
        }),
    )
    .await;
    wait_for_live_uploaded(&srv, "alice@example.com", "shared-dev", 101).await;

    let expected_initial = json!({
        "name": "Alice MacBook",
        "model": "MacBook Pro",
        "modelId": "Mac15,3",
        "os": "macOS",
        "osVersion": "15.2",
        "arch": "arm64",
        "appVersion": "1.4.3"
    });
    let alice_dev = srv.find_device("alice@example.com", "shared-dev").await;
    assert_eq!(alice_dev["deviceInfo"], expected_initial);
    let ts1 = read_device_info_updated_at(&srv.store, alice.id, "shared-dev")
        .expect("device_info row inserted");

    // 2. Repeated identical / subset heartbeats do NOT rewrite DB (`updated_at_ms` unchanged).
    sleep(Duration::from_millis(10)).await;
    for i in 0..3u64 {
        send_ws_json(
            &mut ws,
            &json!({
                "type": "heartbeat",
                "revision": 1,
                "state": "connected",
                "uploaded": 110 + i,
                "deviceInfo": expected_initial
            }),
        )
        .await;
    }
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 113,
            "deviceInfo": { "os": "macOS" }
        }),
    )
    .await;
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 114
        }),
    )
    .await;
    wait_for_live_uploaded(&srv, "alice@example.com", "shared-dev", 114).await;
    assert_eq!(
        read_device_info_updated_at(&srv.store, alice.id, "shared-dev"),
        Some(ts1)
    );

    // 3. Reconnecting with the SAME token and sending identical deviceInfo still does NOT rewrite DB.
    let _ = ws.close(None).await;
    sleep(Duration::from_millis(20)).await;
    // Offline: deviceInfo remains visible!
    let offline_dev = srv.find_device("alice@example.com", "shared-dev").await;
    assert_eq!(offline_dev["revoked"], false);
    assert_eq!(offline_dev["deviceInfo"], expected_initial);

    let mut ws = srv.connect_ws(&alice_tok).await;
    sleep(Duration::from_millis(10)).await;
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 120,
            "deviceInfo": expected_initial
        }),
    )
    .await;
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 121
        }),
    )
    .await;
    wait_for_live_uploaded(&srv, "alice@example.com", "shared-dev", 121).await;
    assert_eq!(
        read_device_info_updated_at(&srv.store, alice.id, "shared-dev"),
        Some(ts1)
    );

    // 4. Changed appVersion updates DB and merges with existing fields.
    sleep(Duration::from_millis(10)).await;
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 130,
            "deviceInfo": { "appVersion": "1.5.0" }
        }),
    )
    .await;
    send_ws_json(
        &mut ws,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 131
        }),
    )
    .await;
    wait_for_live_uploaded(&srv, "alice@example.com", "shared-dev", 131).await;
    let ts2 = read_device_info_updated_at(&srv.store, alice.id, "shared-dev").unwrap();
    assert!(ts2 > ts1, "expected updated_at_ms to advance on change");
    let updated_dev = srv.find_device("alice@example.com", "shared-dev").await;
    assert_eq!(updated_dev["deviceInfo"]["appVersion"], "1.5.0");
    assert_eq!(updated_dev["deviceInfo"]["name"], "Alice MacBook");

    // 5. Many heartbeats (> MAX_INVALID_CLIENT_MESSAGES = 16) with malformed deviceInfo do not drop
    //    the heartbeat, do not close the socket, and do not overwrite stored info.
    for i in 0..20u64 {
        let bad = match i % 5 {
            0 => json!("not-an-object"),
            1 => json!(12345),
            2 => json!(["a", "b"]),
            3 => json!({ "name": "z".repeat(129), "os": 99 }),
            _ => json!({ "appVersion": "9.9.9\n", "arch": "\u{202e}evil" }),
        };
        send_ws_json(
            &mut ws,
            &json!({
                "type": "heartbeat",
                "revision": 1,
                "state": "connected",
                "uploaded": 200 + i,
                "deviceInfo": bad
            }),
        )
        .await;
    }
    wait_for_live_uploaded(&srv, "alice@example.com", "shared-dev", 219).await;
    assert_eq!(
        read_device_info_updated_at(&srv.store, alice.id, "shared-dev"),
        Some(ts2)
    );
    assert_eq!(
        srv.find_device("alice@example.com", "shared-dev").await["deviceInfo"]["appVersion"],
        "1.5.0"
    );

    // 6. Cross-account and cross-device isolation (same deviceId under Bob, different deviceId under Alice).
    srv.login_token(json!({
        "email": "bob@example.com",
        "password": "secret-pass-123",
        "deviceId": "shared-dev",
        "deviceInfo": { "name": "Bob Linux", "os": "Linux" }
    }))
    .await;
    let alice_other_tok = srv
        .login_token(json!({
            "email": "alice@example.com",
            "password": "secret-pass-123",
            "deviceId": "other-dev",
            "deviceInfo": { "name": "Alice Phone", "os": "iOS" }
        }))
        .await;
    assert_eq!(
        srv.find_device("alice@example.com", "shared-dev").await["deviceInfo"]["name"],
        "Alice MacBook"
    );
    assert_eq!(
        srv.find_device("bob@example.com", "shared-dev").await["deviceInfo"],
        json!({ "name": "Bob Linux", "os": "Linux" })
    );
    assert_eq!(
        srv.find_device("alice@example.com", "other-dev").await["deviceInfo"],
        json!({ "name": "Alice Phone", "os": "iOS" })
    );

    // 7. Re-login on Alice's shared-dev with identical deviceInfo does NOT rewrite DB.
    let expected_updated = srv.find_device("alice@example.com", "shared-dev").await["deviceInfo"].clone();
    sleep(Duration::from_millis(10)).await;
    let _alice_tok_relogin = srv
        .login_token(json!({
            "email": "alice@example.com",
            "password": "secret-pass-123",
            "deviceId": "shared-dev",
            "deviceInfo": expected_updated
        }))
        .await;
    assert_eq!(
        read_device_info_updated_at(&srv.store, alice.id, "shared-dev"),
        Some(ts2)
    );
    let _ = ws.close(None).await;

    // 8. Stale / expired WS session cannot write back deviceInfo after out-of-process revocation.
    let mut ws_stale = srv.connect_ws(&_alice_tok_relogin).await;
    wait_for_config_updated(&mut ws_stale, 1).await;

    // Revoke directly in DB without notifying the hub (simulating CLI revocation before db_poll).
    srv.store
        .revoke_device("shared-dev", Some("alice@example.com"))
        .unwrap();

    send_ws_json(
        &mut ws_stale,
        &json!({
            "type": "heartbeat",
            "revision": 1,
            "state": "connected",
            "uploaded": 999,
            "deviceInfo": { "name": "StaleWriteBack", "appVersion": "0.0.1" }
        }),
    )
    .await;
    // Send a Ping after the heartbeat; the server reads WS frames sequentially, so Pong is
    // sent only after the preceding heartbeat's DB check finishes.
    ws_stale
        .send(WsMessage::Ping(vec![1, 2, 3].into()))
        .await
        .expect("send ping");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for pong barrier");
        match timeout(remaining, ws_stale.next()).await {
            Ok(Some(Ok(WsMessage::Pong(_)))) => break,
            Ok(Some(Ok(WsMessage::Ping(p)))) => {
                let _ = ws_stale.send(WsMessage::Pong(p)).await;
            }
            other => panic!("unexpected ws message while waiting for pong: {other:?}"),
        }
    }
    let _ = ws_stale.close(None).await;

    let revoked_dev = srv.find_device("alice@example.com", "shared-dev").await;
    assert_eq!(revoked_dev["revoked"], true);
    assert_eq!(revoked_dev["deviceInfo"]["name"], "Alice MacBook");
    assert_eq!(revoked_dev["deviceInfo"]["appVersion"], "1.5.0");
    assert_eq!(
        read_device_info_updated_at(&srv.store, alice.id, "shared-dev"),
        Some(ts2)
    );

    // 9. Forced admin revoke & self-logout keep deviceInfo visible in /admin/api/devices.
    let (status, _) = srv
        .admin_post(
            "/admin/api/devices/revoke",
            json!({ "email": "bob@example.com", "deviceId": "shared-dev" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let bob_revoked = srv.find_device("bob@example.com", "shared-dev").await;
    assert_eq!(bob_revoked["revoked"], true);
    assert_eq!(
        bob_revoked["deviceInfo"],
        json!({ "name": "Bob Linux", "os": "Linux" })
    );

    let logout_resp = srv
        .client
        .post(srv.http_url("/v1/logout"))
        .header(header::AUTHORIZATION, format!("Bearer {alice_other_tok}"))
        .json(&json!({}))
        .send()
        .await
        .expect("logout");
    assert_eq!(logout_resp.status(), StatusCode::OK);
    let other_revoked = srv.find_device("alice@example.com", "other-dev").await;
    assert_eq!(other_revoked["revoked"], true);
    assert_eq!(
        other_revoked["deviceInfo"],
        json!({ "name": "Alice Phone", "os": "iOS" })
    );

    // 10. Direct store-level session binding & rotation & disabled-user guards.
    let s1 = srv
        .store
        .create_device_session_with_info(
            alice.id,
            "rot-dev",
            &hash_session_token("rot-tok-1"),
            Some(&DeviceInfo {
                name: Some("V1".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    let s2 = srv
        .store
        .create_device_session_with_info(
            alice.id,
            "rot-dev",
            &hash_session_token("rot-tok-2"),
            Some(&DeviceInfo {
                name: Some("V2".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    let stale_outcome = srv
        .store
        .upsert_device_info_for_session(
            s1,
            alice.id,
            "rot-dev",
            &DeviceInfo {
                name: Some("StaleV1".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(stale_outcome, DeviceInfoWriteOutcome::SessionInactive);

    // Mismatched user_id or device_id cannot write using s2.
    assert_eq!(
        srv.store
            .upsert_device_info_for_session(
                s2,
                bob.id,
                "rot-dev",
                &DeviceInfo {
                    name: Some("CrossUser".into()),
                    ..Default::default()
                },
            )
            .unwrap(),
        DeviceInfoWriteOutcome::SessionInactive
    );
    assert_eq!(
        srv.store
            .upsert_device_info_for_session(
                s2,
                alice.id,
                "other-dev",
                &DeviceInfo {
                    name: Some("CrossDevice".into()),
                    ..Default::default()
                },
            )
            .unwrap(),
        DeviceInfoWriteOutcome::SessionInactive
    );

    // Identical write on active s2 is Unchanged.
    assert_eq!(
        srv.store
            .upsert_device_info_for_session(
                s2,
                alice.id,
                "rot-dev",
                &DeviceInfo {
                    name: Some("V2".into()),
                    ..Default::default()
                },
            )
            .unwrap(),
        DeviceInfoWriteOutcome::Unchanged(DeviceInfo {
            name: Some("V2".into()),
            ..Default::default()
        })
    );

    // Disabled user cannot write even with unrevoked session row.
    raw_conn(&srv.store)
        .execute("UPDATE users SET disabled = 1 WHERE id = ?1", params![alice.id])
        .unwrap();
    assert_eq!(
        srv.store
            .upsert_device_info_for_session(
                s2,
                alice.id,
                "rot-dev",
                &DeviceInfo {
                    name: Some("DisabledV3".into()),
                    ..Default::default()
                },
            )
            .unwrap(),
        DeviceInfoWriteOutcome::SessionInactive
    );
    assert_eq!(
        srv.find_device("alice@example.com", "rot-dev").await["deviceInfo"]["name"],
        "V2"
    );
}
