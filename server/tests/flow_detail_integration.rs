//! End-to-end contract for the optional flow `detail` object: client upload and live WebSocket in,
//! Admin API out, plus compatibility with rows and clients that predate it.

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
use dingo_server::store::{now_ms, ConnectionsQuery, Store, SIGNING_KEY_FILENAME};

const ADMIN_TOKEN: &str = "dingo-detail-admin-token-0123456789abcdef0123456789";

struct Server {
    _dir: TempDir,
    base: String,
    store: Store,
    client: reqwest::Client,
    token: String,
}

impl Server {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open_in_dir(dir.path()).unwrap();
        store
            .create_user(
                "alice@example.com",
                &hash_password("password-123456").unwrap(),
            )
            .unwrap();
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

        let client = reqwest::Client::new();
        let login: LoginResponse = client
            .post(format!("http://{base}/v1/login"))
            .json(&json!({"email": "alice@example.com", "password": "password-123456", "deviceId": "dev-1"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            _dir: dir,
            base,
            store,
            client,
            token: login.token,
        }
    }

    async fn upload(&self, connections: Value) -> StatusCode {
        self.client
            .post(format!("http://{}/v1/diagnostics", self.base))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .json(&json!({ "connections": connections }))
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn admin(&self, path: &str) -> (StatusCode, Value) {
        let response = self
            .client
            .get(format!("http://{}/admin/api{path}", self.base))
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Domains matching `query`, in the order the Admin API returns them.
    async fn domains(&self, query: &str) -> Vec<String> {
        let (status, body) = self.admin(&format!("/connections?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        let rows = body["connections"].as_array().unwrap();
        assert_eq!(body["total"], rows.len(), "{query}");
        rows.iter()
            .map(|r| r["domain"].as_str().unwrap().to_string())
            .collect()
    }
}

fn sample(n: u8, domain: &str, status: &str, detail: Option<Value>) -> Value {
    let mut entry = json!({
        "id": format!("00000000-0000-4000-8000-0000000000{n:02}"),
        "startedAt": now_ms() - 10_000,
        "endedAt": now_ms() - 10_000 + i64::from(n),
        "domain": domain,
        "uploaded": 1,
        "downloaded": 2,
        "route": ["HK 01", "Proxy"],
        "status": status,
    });
    if let Some(detail) = detail {
        entry["detail"] = detail;
    }
    entry
}

#[tokio::test]
async fn upload_stores_detail_and_admin_filters_it() {
    let server = Server::start().await;
    let detail = json!({
        "success": true, "stage": "relay", "port": 443, "appProtocol": "https",
        "proxyProtocol": "Trojan", "routeState": "confirmed", "group": "Proxy", "node": "HK 01",
    });
    let status = server
        .upload(json!([
            sample(1, "ok.example.com", "closed", Some(detail)),
            sample(2, "legacy.example.com", "closed", None),
            sample(
                3,
                "bad.example.com",
                "failed",
                Some(json!({
                    "success": true, "stage": "handshake", "reason": "tlsFailed", "port": 8443,
                    "appProtocol": "tls", "proxyProtocol": "ss",
                }))
            ),
            sample(
                4,
                "junk.example.com",
                "closed",
                Some(json!({
                    "success": "true", "stage": "later-stage", "reason": "secret=abc", "port": 0,
                    "node": "192.0.2.1:443", "group": "https://u:p@example.com", "extra": "x",
                }))
            ),
        ]))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unknown detail values never reject a batch"
    );

    let (_, body) = server.admin("/connections").await;
    let rows = body["connections"].as_array().unwrap();
    // Newest `endedAt` first.
    assert_eq!(
        rows.iter()
            .map(|r| r["domain"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "junk.example.com",
            "bad.example.com",
            "legacy.example.com",
            "ok.example.com"
        ]
    );
    assert_eq!(rows[3]["id"], "00000000-0000-4000-8000-000000000001");
    assert_eq!(rows[3]["status"], "success");
    assert_eq!(rows[3]["route"], json!(["HK 01", "Proxy"]));
    assert_eq!(rows[3]["detail"]["proxyProtocol"], "trojan");
    assert_eq!(rows[3]["detail"]["node"], "HK 01");
    assert_eq!(rows[2]["status"], "closed");
    assert!(rows[2].get("detail").is_none());
    assert_eq!(rows[1]["status"], "failed");
    assert!(rows[1]["detail"].get("success").is_none());
    assert!(rows[0].get("detail").is_none());
    assert_eq!(rows[0]["status"], "closed");

    assert_eq!(server.domains("status=success").await, ["ok.example.com"]);
    assert_eq!(
        server.domains("status=closed").await,
        ["junk.example.com", "legacy.example.com"]
    );
    for query in [
        "stage=handshake",
        "reason=tlsFailed",
        "appProtocol=tls",
        "proxyProtocol=SS",
        "port=8443",
        "port=8443&route=HK",
        "status=failed&stage=handshake",
    ] {
        assert_eq!(server.domains(query).await, ["bad.example.com"], "{query}");
    }
    assert_eq!(
        server.domains("status=success&route=HK").await,
        ["ok.example.com"]
    );

    // Paging applies the same predicates and keeps placeholders aligned.
    let (_, page) = server
        .admin("/connections?status=closed&limit=1&offset=1")
        .await;
    assert_eq!(page["total"], 2);
    assert_eq!(page["connections"][0]["domain"], "legacy.example.com");

    for query in [
        "stage=nope",
        "reason=nope",
        "appProtocol=ftp",
        "proxyProtocol=1.2.3.4",
        "port=0",
        "port=65536",
    ] {
        let (status, _) = server.admin(&format!("/connections?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
async fn connection_id_filter_is_exact_and_combines_with_the_other_filters() {
    let server = Server::start().await;
    let first = sample(10, "one.example.com", "closed", None);
    let ended_at = first["endedAt"].as_i64().unwrap();
    let second = sample(11, "two.example.com", "closed", None);
    assert_eq!(server.upload(json!([first, second])).await, StatusCode::OK);
    let id = "00000000-0000-4000-8000-000000000010";

    for query in [
        format!("connectionId={id}"),
        format!("connectionId={}", id.to_uppercase()),
        format!("connectionId={id}&email=alice@example.com&deviceId=dev-1"),
        format!("connectionId={id}&from={ended_at}&to={}", ended_at + 1),
        format!("connectionId={id}&route=HK"),
    ] {
        assert_eq!(server.domains(&query).await, ["one.example.com"], "{query}");
    }
    for query in [
        format!("connectionId={id}&deviceId=dev-2"),
        format!("connectionId={id}&to={ended_at}"),
        "connectionId=00000000-0000-4000-8000-000000000099".to_string(),
    ] {
        assert!(server.domains(&query).await.is_empty(), "{query}");
    }

    // `total` counts the filtered set, before paging.
    let (_, page) = server
        .admin(&format!("/connections?connectionId={id}&offset=1"))
        .await;
    assert_eq!(page["total"], 1);
    assert_eq!(page["connections"], json!([]));

    let (status, _) = server.admin("/connections?connectionId=00000000").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn database_from_before_detail_migrates_and_keeps_its_rows() {
    let server = Server::start().await;
    assert_eq!(
        server
            .upload(json!([sample(1, "old.example.com", "closed", None)]))
            .await,
        StatusCode::OK
    );
    let path = server.store.db_path().to_path_buf();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DROP INDEX idx_diag_conn_route;
             ALTER TABLE diagnostic_connections DROP COLUMN detail_json",
        )
        .unwrap();

    let migrated = Store::open(&path).unwrap();
    let page = migrated
        .list_admin_connections(
            &ConnectionsQuery {
                limit: 10,
                ..Default::default()
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.connections[0].status.as_deref(), Some("closed"));
    assert!(page.connections[0].detail.is_none());
}

#[tokio::test]
async fn live_snapshot_passes_sanitised_detail_through() {
    let server = Server::start().await;
    let mut request = format!("ws://{}/v1/events", server.base)
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", server.token).parse().unwrap(),
    );
    let (mut ws, _) = connect_async(request).await.unwrap();
    tokio::spawn({
        let snapshot = json!({
            "type": "connections",
            "partial": false,
            "flows": [
                {"id": "live-1", "status": "active", "detail": {
                    "stage": "dial", "port": 443, "routeState": "planned", "group": "Auto",
                    "password": "hunter2",
                }},
                {"id": "live-2", "status": "active"},
            ],
        });
        async move {
            ws.send(Message::Text(snapshot.to_string().into()))
                .await
                .unwrap();
            while ws.next().await.is_some() {}
        }
    });

    let flows = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, body) = server.admin("/live?watch=1").await;
            if let Some(flows) = body["devices"][0]["flows"].as_array() {
                if !flows.is_empty() {
                    return flows.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("live flows");

    assert_eq!(
        flows[0]["detail"],
        json!({"stage": "dial", "port": 443, "routeState": "planned", "group": "Auto"})
    );
    assert_eq!(flows[0]["status"], "active");
    assert!(flows[1].get("detail").is_none());
}

#[tokio::test]
async fn route_hops_of_65_and_128_characters_are_stored_and_129_is_refused() {
    let server = Server::start().await;
    for (n, chars, expected) in [
        (1, 65, StatusCode::OK),
        (2, 128, StatusCode::OK),
        (3, 129, StatusCode::BAD_REQUEST),
    ] {
        let hop = "组".repeat(chars);
        let mut entry = sample(n, &format!("hop{chars}.example.com"), "closed", None);
        entry["route"] = json!([hop, "Proxy"]);
        assert_eq!(server.upload(json!([entry])).await, expected, "{chars}");
        let (_, body) = server
            .admin(&format!("/connections?domain=hop{chars}.example.com"))
            .await;
        if expected == StatusCode::OK {
            assert_eq!(body["connections"][0]["route"], json!([hop, "Proxy"]));
        } else {
            assert_eq!(body["total"], 0);
        }
    }
}

#[tokio::test]
async fn routes_filters_and_stats_claim_only_what_was_dialed() {
    let server = Server::start().await;
    let row = |n: u8, domain: &str, route: Value, outbound: &str, detail: Option<Value>| {
        let mut entry = sample(n, domain, "closed", detail);
        entry["route"] = route;
        entry["policy"] = json!("负载均衡");
        entry["outbound"] = json!(outbound);
        entry
    };
    let chain = json!(["香港-02", "香港自动", "负载均衡"]);
    let group = |state: &str, node: Option<&str>| {
        let mut detail = json!({"routeState": state, "group": "负载均衡"});
        if let Some(node) = node {
            detail["node"] = json!(node);
        }
        Some(detail)
    };
    let status = server
        .upload(json!([
            row(1, "moved.test", chain.clone(), "香港-02", group("confirmed", Some("HK 01"))),
            row(2, "same.test", chain.clone(), "香港-02", group("confirmed", Some("香港-02"))),
            row(3, "planned.test", chain.clone(), "香港-02", group("planned", None)),
            row(4, "empty.test", json!(["负载均衡"]), "负载均衡", group("unresolved", None)),
            row(5, "refused.test", chain.clone(), "香港-02", group("confirmed", None)),
            row(6, "dropped.test", json!([]), "未知出口", group("planned", None)),
            row(7, "old.test", json!(["直连"]), "直连", None),
            row(8, "direct.test", json!(["DIRECT"]), "直连",
                Some(json!({"routeState": "confirmed", "node": "DIRECT"}))),
        ]))
        .await;
    assert_eq!(status, StatusCode::OK);

    let found = |key: &str, value: &str| {
        let url = reqwest::Url::parse_with_params("http://x/", [(key, value)]).unwrap();
        url.query().unwrap().to_string()
    };
    // Newest first. The preselection matches only the row that really used it.
    for (key, value, want) in [
        ("route", "香港-02", &["same.test"][..]),
        ("route", "香港自动", &["same.test"][..]),
        ("route", "负载均衡 → HK 01", &["moved.test"][..]),
        ("route", "HK 01>负载均衡", &["moved.test"][..]),
        ("route", "负载均衡 → 香港自动 → 香港-02", &["same.test"][..]),
        ("outbound", "香港-02", &["same.test"][..]),
        ("outbound", "HK 01", &["moved.test"][..]),
        ("outbound", "直连", &["direct.test", "old.test"][..]),
        ("outbound", "DIRECT", &["direct.test"][..]),
        ("outbound", "负载均衡", &[][..]),
    ] {
        assert_eq!(server.domains(&found(key, value)).await, want, "{key}={value}");
    }
    let (_, body) = server
        .admin(&format!(
            "/connections?limit=1&offset=1&{}",
            found("route", "负载均衡")
        ))
        .await;
    assert_eq!(body["total"], 6);
    assert_eq!(body["connections"][0]["domain"], "refused.test");
    // The stored row is returned as reported.
    assert_eq!(body["connections"][0]["route"], chain);

    let (status, stats) = server.admin("/stats").await;
    assert_eq!(status, StatusCode::OK);
    let mut routes: Vec<(String, i64, bool)> = stats["topRoutes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["route"].as_str().unwrap().to_owned(),
                r["count"].as_i64().unwrap(),
                r["unconfirmed"] == true,
            )
        })
        .collect();
    routes.sort();
    let want = [
        ("DIRECT", 1, false),
        ("HK 01 → 负载均衡", 1, false),
        ("直连", 1, false),
        ("负载均衡", 4, true),
        ("香港-02 → 香港自动 → 负载均衡", 1, false),
    ]
    .map(|(route, count, unconfirmed)| (route.to_owned(), count, unconfirmed));
    assert_eq!(routes, want);
}

#[tokio::test]
async fn a_stats_route_row_opens_exactly_the_connections_it_counted() {
    let server = Server::start().await;
    let row = |n: u8, route: Value, detail: Option<Value>| {
        let mut entry = sample(n, &format!("r{n}.test"), "closed", detail);
        entry["route"] = route;
        entry
    };
    let planned = json!({"routeState": "planned", "group": "Hong Kong"});
    let status = server
        .upload(json!([
            // The group alone: no node is confirmed.
            row(1, json!(["HK 01", "Hong Kong"]), Some(planned.clone())),
            row(2, json!(["HK 02", "Hong Kong"]), Some(planned)),
            // The same name, reported by a client that says nothing about the dial.
            row(3, json!(["Hong Kong"]), None),
            // Names and chains that contain it.
            row(4, json!(["HK 01", "Hong Kong"]), None),
            row(5, json!(["Hong Kong", "Proxy"]), None),
            row(6, json!(["Hong Kong 2"]), None),
            row(7, json!(["HK 01", "Hong Kong", "Proxy"]), None),
            // No path at all, confirmed and not.
            row(8, json!([]), None),
            row(9, json!([]), Some(json!({"routeState": "unresolved"}))),
        ]))
        .await;
    assert_eq!(status, StatusCode::OK);

    let filter = |label: &str, unconfirmed: bool| {
        let key = json!([label, unconfirmed]).to_string();
        let url = reqwest::Url::parse_with_params("http://x/", [("routeKey", key)]).unwrap();
        url.query().unwrap().to_string()
    };
    // Newest first.
    for (label, unconfirmed, want) in [
        ("Hong Kong", true, &["r2.test", "r1.test"][..]),
        ("Hong Kong", false, &["r3.test"][..]),
        ("HK 01 → Hong Kong", false, &["r4.test"][..]),
        ("Hong Kong → Proxy", false, &["r5.test"][..]),
        ("", false, &["r8.test"][..]),
        ("", true, &["r9.test"][..]),
        // Exact: neither case nor direction is loosened.
        ("hong kong", false, &[][..]),
        ("Hong Kong → HK 01", false, &[][..]),
    ] {
        assert_eq!(
            server.domains(&filter(label, unconfirmed)).await,
            want,
            "{label} {unconfirmed}"
        );
    }

    let (status, stats) = server.admin("/stats").await;
    assert_eq!(status, StatusCode::OK);
    let rows = stats["topRoutes"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    for r in rows {
        let query = filter(r["route"].as_str().unwrap(), r["unconfirmed"] == true);
        assert_eq!(server.domains(&query).await.len(), r["count"], "{r}");
    }

    // Paging and the other filters still apply; a manual search stays a substring search.
    let (_, body) = server
        .admin(&format!(
            "/connections?limit=1&offset=1&{}",
            filter("Hong Kong", true)
        ))
        .await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["connections"][0]["domain"], "r1.test");
    let combined = format!("domain=r2&{}", filter("Hong Kong", true));
    assert_eq!(server.domains(&combined).await, ["r2.test"]);
    assert_eq!(server.domains("route=Hong%20Kong").await.len(), 7);
    let (status, _) = server.admin("/connections?routeKey=Hong%20Kong").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
