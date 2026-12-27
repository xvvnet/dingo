//! Failed and timed-out connection samples uploaded to `/v1/diagnostics` become fault logs that
//! lead back to the exact stored connection.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, StatusCode};
use futures_util::{SinkExt, StreamExt};
use rusqlite::Connection;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use dingo_server::api::{build_router, AppState, LoginResponse};
use dingo_server::crypto::{hash_password, AdminTokenVerifier, ProfileSigner};
use dingo_server::store::{
    now_ms, DiagnosticConnectionInput, DiagnosticsOrigin, RuntimeLogInput, RuntimeLogQuery, Store,
    MAX_FLOW_LOGS_PER_DEVICE, SIGNING_KEY_FILENAME,
};

const ADMIN_TOKEN: &str = "dingo-faults-admin-token-0123456789abcdef0123456789";
const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";

struct Server {
    _dir: TempDir,
    base: String,
    store: Store,
    client: reqwest::Client,
}

impl Server {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open_in_dir(dir.path()).unwrap();
        for email in [ALICE, BOB] {
            store
                .create_user(email, &hash_password("password-123456").unwrap())
                .unwrap();
        }
        let (signer, _) =
            ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).unwrap();
        let verifier = Arc::new(AdminTokenVerifier::from_token(ADMIN_TOKEN).unwrap());
        let app = build_router(AppState::new(
            store.clone(),
            Arc::new(signer),
            3600,
            Some(verifier),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            _dir: dir,
            base,
            store,
            client: reqwest::Client::new(),
        }
    }

    async fn login(&self, email: &str) -> String {
        let login: LoginResponse = self
            .client
            .post(format!("http://{}/v1/login", self.base))
            .json(&json!({"email": email, "password": "password-123456", "deviceId": "dev-1"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        login.token
    }

    async fn upload(&self, token: &str, connections: &[Value]) {
        let status = self
            .client
            .post(format!("http://{}/v1/diagnostics", self.base))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .json(&json!({ "connections": connections }))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, StatusCode::OK);
    }

    async fn admin(&self, path: &str) -> Value {
        let response = self
            .client
            .get(format!("http://{}/admin/api{path}", self.base))
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.json().await.unwrap()
    }

    async fn logs(&self, query: &str) -> Vec<Value> {
        self.admin(&format!("/logs?limit=500{query}")).await["logs"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// Follow a log row back to its connection, scoped to the row's account and device.
    async fn connection_for(&self, log: &Value) -> Value {
        let body = self
            .admin(&format!(
                "/connections?connectionId={}&email={}&deviceId={}",
                log["connectionId"].as_str().unwrap(),
                log["email"].as_str().unwrap(),
                log["deviceId"].as_str().unwrap(),
            ))
            .await;
        assert_eq!(body["total"], 1, "{log}");
        body["connections"][0].clone()
    }
}

fn id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn sample(n: u32, ended_at: i64, status: Option<&str>, detail: Option<Value>) -> Value {
    let mut entry = json!({
        "id": id(n),
        "startedAt": ended_at - 1_000,
        "endedAt": ended_at,
        "domain": format!("host{n}.example.com"),
        "uploaded": 0,
        "downloaded": 0,
        "route": ["Proxy"],
    });
    if let Some(status) = status {
        entry["status"] = json!(status);
    }
    if let Some(detail) = detail {
        entry["detail"] = detail;
    }
    entry
}

fn tls() -> Value {
    json!({"stage": "handshake", "reason": "tlsFailed"})
}

#[tokio::test]
async fn failures_become_merged_logs_that_resolve_to_their_connection() {
    let server = Server::start().await;
    let token = server.login(ALICE).await;
    let t = now_ms() - 60_000;
    let batch = [
        sample(1, t, Some("failed"), Some(tls())),
        sample(2, t + 1, Some("failed"), Some(tls())),
        // Samples from engines without `detail`.
        sample(3, t + 2, Some("timeout"), None),
        sample(4, t + 3, Some("failed"), None),
        // Not failures.
        sample(5, t + 4, Some("closed"), Some(tls())),
        sample(6, t + 5, Some("blocked"), None),
        sample(7, t + 6, None, None),
    ];
    server.upload(&token, &batch).await;
    // A retried upload must not inflate counts.
    server.upload(&token, &batch).await;

    let logs = server.logs("").await;
    let summary: Vec<_> = logs
        .iter()
        .map(|l| {
            json!([
                l["code"],
                l["stage"],
                l["reason"],
                l["count"],
                l["connectionId"],
                l["at"]
            ])
        })
        .collect();
    assert_eq!(
        summary,
        [
            json!(["flow_failed", null, "unknown", 1, id(4), t + 3]),
            json!(["flow_timeout", null, "timeout", 1, id(3), t + 2]),
            json!(["flow_failed", "handshake", "tlsFailed", 2, id(1), t]),
        ]
    );
    for log in &logs {
        assert_eq!(
            (
                &log["email"],
                &log["deviceId"],
                &log["level"],
                &log["module"]
            ),
            (
                &json!(ALICE),
                &json!("dev-1"),
                &json!("warn"),
                &json!("connection")
            )
        );
        let connection = server.connection_for(log).await;
        assert_eq!(connection["id"], log["connectionId"]);
        assert_eq!(connection["endedAt"], log["at"]);
        // No target or route is copied into the log.
        assert!(!log.to_string().contains("host"));
        assert!(log.get("domain").is_none() && log.get("route").is_none());
    }
    assert_eq!(server.logs("&module=connection&level=warn").await.len(), 3);
}

#[tokio::test]
async fn accounts_sessions_and_config_revisions_never_share_a_row() {
    let server = Server::start().await;
    let alice = server.login(ALICE).await;
    let bob = server.login(BOB).await;
    let t = now_ms() - 60_000;
    // Same device id and even the same connection id under two accounts.
    server
        .upload(&alice, &[sample(1, t, Some("failed"), Some(tls()))])
        .await;
    server
        .upload(&bob, &[sample(1, t, Some("failed"), Some(tls()))])
        .await;
    let alice_again = server.login(ALICE).await;
    server
        .upload(&alice_again, &[sample(2, t, Some("failed"), Some(tls()))])
        .await;

    // The same session after it reports a configuration revision.
    let mut request = format!("ws://{}/v1/events", server.base)
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "Authorization",
        format!("Bearer {alice_again}").parse().unwrap(),
    );
    let (mut ws, _) = connect_async(request).await.unwrap();
    let heartbeat = json!({
        "type": "heartbeat", "revision": 7, "state": "connected",
        "uploaded": 0, "downloaded": 0, "activeTcp": 0,
    });
    ws.send(Message::Text(heartbeat.to_string().into()))
        .await
        .unwrap();
    tokio::spawn(async move { while ws.next().await.is_some() {} });
    tokio::time::timeout(Duration::from_secs(5), async {
        while server.admin("/live").await["devices"][0]["revision"] != 7 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("heartbeat recorded");
    server
        .upload(&alice_again, &[sample(3, t, Some("failed"), Some(tls()))])
        .await;

    let mine = server.logs(&format!("&email={ALICE}")).await;
    assert_eq!(mine.len(), 3);
    assert!(mine.iter().all(|l| l["count"] == 1));
    assert_eq!(mine[0]["configRevision"], 7);
    assert!(mine[1].get("configRevision").is_none());
    for log in &mine {
        server.connection_for(log).await;
    }
    let theirs = server.logs(&format!("&email={BOB}")).await;
    assert_eq!(theirs.len(), 1);
    assert_eq!(server.connection_for(&theirs[0]).await["email"], BOB);
}

#[tokio::test]
async fn a_failure_flood_is_capped_and_leaves_client_logs_alone() {
    let server = Server::start().await;
    let user = server.store.get_user_by_email(ALICE).unwrap().unwrap().id;
    let now = now_ms();
    let client_log = RuntimeLogInput {
        node: None,
        group: None,
        at_ms: now - 3_600_000,
        level: "error",
        module: "tunnel",
        code: "start_failed",
        connection_id: None,
        reason: None,
        resource: None,
        count: 1,
    };
    server
        .store
        .record_runtime_logs(user, "dev-1", &[client_log], now)
        .unwrap();

    // A new session per sample defeats merging: the worst case for row growth.
    let total = MAX_FLOW_LOGS_PER_DEVICE as u32 + 20;
    for n in 0..total {
        let origin = DiagnosticsOrigin {
            session_id: i64::from(n),
            config_revision: 0,
        };
        let item = DiagnosticConnectionInput {
            sample_id: id(n),
            started_at_ms: now - 1_000,
            ended_at_ms: now - 1_000 + i64::from(n),
            domain: "a.example.com".into(),
            status: Some("failed".into()),
            ..Default::default()
        };
        server
            .store
            .record_session_diagnostics(user, "dev-1", origin, &[item])
            .unwrap();
    }

    let query = RuntimeLogQuery {
        limit: 500,
        ..Default::default()
    };
    let (count, rows) = server.store.list_runtime_logs(&query, now_ms()).unwrap();
    assert_eq!(count, MAX_FLOW_LOGS_PER_DEVICE as u64 + 1);
    assert_eq!(rows[0].connection_id, Some(id(total - 1)));
    assert!(rows.iter().any(|r| r.code == "start_failed"));
}

#[tokio::test]
async fn health_warnings_merge_by_name_and_show_it_to_administrators() {
    let server = Server::start().await;
    server.login(ALICE).await;
    let user = server.store.get_user_by_email(ALICE).unwrap().unwrap().id;
    let now = now_ms();
    let warning = |group: Option<&str>, node: &str| RuntimeLogInput {
        at_ms: now,
        level: "warn",
        module: "network",
        code: if group.is_some() {
            "group_unhealthy"
        } else {
            "node_unhealthy"
        },
        connection_id: None,
        reason: Some("check_failed"),
        resource: None,
        node: Some(node.to_owned()),
        group: group.map(str::to_owned),
        count: 1,
    };
    let batch = [
        warning(None, "HK 1"),
        warning(None, "HK 2"),
        warning(Some("Auto"), "HK 1"),
        warning(None, "HK 1"),
    ];
    server
        .store
        .record_runtime_logs(user, "dev-1", &batch, now)
        .unwrap();

    let logs = server.logs("&module=network").await;
    let summary: Vec<_> = logs
        .iter()
        .map(|log| {
            (
                log["group"].as_str(),
                log["node"].as_str().unwrap(),
                log["count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (Some("Auto"), "HK 1", 1),
            (None, "HK 2", 1),
            (None, "HK 1", 2)
        ]
    );
}

#[tokio::test]
async fn database_with_the_earlier_log_table_migrates_and_keeps_its_rows() {
    let server = Server::start().await;
    let token = server.login(ALICE).await;
    server
        .upload(&token, &[sample(1, now_ms() - 1_000, Some("failed"), None)])
        .await;
    let path = server.store.db_path().to_path_buf();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "ALTER TABLE runtime_logs DROP COLUMN stage;
             ALTER TABLE runtime_logs DROP COLUMN session_id;
             ALTER TABLE runtime_logs DROP COLUMN config_revision;
             ALTER TABLE runtime_logs DROP COLUMN node;
             ALTER TABLE runtime_logs DROP COLUMN proxy_group;",
        )
        .unwrap();

    Store::open(&path).unwrap();
    let logs = server.logs("").await;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0]["connectionId"], id(1));
    assert!(logs[0].get("stage").is_none());

    server
        .upload(&token, &[sample(2, now_ms() - 500, Some("timeout"), None)])
        .await;
    assert_eq!(server.logs("").await.len(), 2);
}
