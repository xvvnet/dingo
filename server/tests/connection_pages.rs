//! Admin connection history: cursor paging while uploads continue, exact lookups and the two ways
//! a route filter reads history.

use rusqlite::{params, Connection};
use tempfile::TempDir;

use dingo_server::store::{now_ms, AdminConnectionsPage, ConnectionsQuery, Store, StoreError};

fn store() -> (TempDir, Store, Connection) {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    for email in ["a@example.com", "b@example.com"] {
        store.create_user(email, "unused-hash").unwrap();
    }
    let raw = Connection::open(store.db_path()).unwrap();
    (dir, store, raw)
}

fn id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn insert(raw: &Connection, user: &str, device: &str, n: u32, ended: i64, node: &str) {
    raw.execute(
        "INSERT INTO diagnostic_connections (
            user_id, device_id, sample_id, started_at_ms, ended_at_ms, domain,
            uploaded_bytes, downloaded_bytes, route_json, received_at_ms, status, detail_json
         ) SELECT id, ?2, ?3, ?4, ?4, 'x.test', 1, 1, json_array(?5, 'Proxy'), ?6, 'closed', ?7
           FROM users WHERE email = ?1",
        params![
            user,
            device,
            id(n),
            ended,
            node,
            now_ms(),
            r#"{"success":true}"#
        ],
    )
    .unwrap();
}

fn page(store: &Store, query: ConnectionsQuery) -> AdminConnectionsPage {
    store.list_admin_connections(&query, now_ms()).unwrap()
}

fn keys(page: &AdminConnectionsPage) -> Vec<(String, String, String)> {
    page.connections
        .iter()
        .map(|c| (c.email.clone(), c.device_id.clone(), c.sample_id.clone()))
        .collect()
}

#[test]
fn cursor_pages_neither_repeat_nor_skip_while_rows_arrive() {
    let (_dir, store, raw) = store();
    let ended = now_ms() - 60_000;
    // One millisecond and one id shared across accounts and devices: only the whole key orders them.
    let mut n = 0;
    for user in ["a@example.com", "b@example.com"] {
        for device in ["d1", "d2"] {
            for sample in 0..5 {
                insert(&raw, user, device, sample, ended, "HK");
                n += 1;
            }
        }
    }
    for sample in 100..110 {
        insert(
            &raw,
            "a@example.com",
            "d1",
            sample,
            ended - i64::from(sample),
            "HK",
        );
        n += 1;
    }

    for route in [None, Some("hk".to_owned())] {
        let base = ConnectionsQuery {
            route,
            limit: 3,
            ..Default::default()
        };
        let before = keys(&page(
            &store,
            ConnectionsQuery {
                limit: 500,
                ..base.clone()
            },
        ));
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut arrivals = 1000;
        loop {
            let got = page(
                &store,
                ConnectionsQuery {
                    cursor,
                    ..base.clone()
                },
            );
            seen.extend(keys(&got));
            // Newer rows arrive between every two pages.
            for _ in 0..4 {
                insert(&raw, "b@example.com", "d3", arrivals, ended + 1000, "HK");
                arrivals += 1;
            }
            cursor = got.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, before, "{:?}", base.route);
        assert!(before.len() >= n);
        raw.execute(
            "DELETE FROM diagnostic_connections WHERE device_id = 'd3'",
            [],
        )
        .unwrap();
    }

    // Offset paging still works for older callers.
    let all = keys(&page(
        &store,
        ConnectionsQuery {
            limit: 500,
            ..Default::default()
        },
    ));
    let second = page(
        &store,
        ConnectionsQuery {
            limit: 3,
            offset: 3,
            ..Default::default()
        },
    );
    assert_eq!(keys(&second), all[3..6]);
    assert_eq!(second.total, n as u64);
    let bad = store.list_admin_connections(
        &ConnectionsQuery {
            cursor: Some("nope".into()),
            limit: 3,
            ..Default::default()
        },
        now_ms(),
    );
    assert!(matches!(bad, Err(StoreError::InvalidInput(_))));
}

#[test]
fn one_connection_is_found_by_id_account_and_device() {
    let (_dir, store, raw) = store();
    let ended = now_ms() - 60_000;
    insert(&raw, "a@example.com", "d1", 1, ended, "HK");
    insert(&raw, "a@example.com", "d2", 1, ended, "HK");
    insert(&raw, "b@example.com", "d1", 1, ended, "SG");
    let exact = ConnectionsQuery {
        connection_id: Some(id(1)),
        email: Some("a@example.com".into()),
        device_id: Some("d2".into()),
        status: Some("success".into()),
        limit: 50,
        ..Default::default()
    };
    let got = page(&store, exact.clone());
    assert_eq!((got.total, got.next_cursor.is_none()), (1, true));
    assert_eq!(got.connections[0].device_id, "d2");
    for miss in [
        ConnectionsQuery {
            email: Some("nobody@example.com".into()),
            ..exact.clone()
        },
        ConnectionsQuery {
            status: Some("closed".into()),
            ..exact.clone()
        },
        ConnectionsQuery {
            route: Some("sg".into()),
            ..exact.clone()
        },
    ] {
        assert_eq!(page(&store, miss).total, 0);
    }
    let routed = page(
        &store,
        ConnectionsQuery {
            route: Some("hk".into()),
            ..exact
        },
    );
    assert_eq!(routed.total, 1);
}

#[test]
fn a_route_with_very_many_rows_pages_in_the_same_order() {
    let (_dir, store, raw) = store();
    let ended = now_ms() - 600_000;
    // Above the size at which a route filter stops sorting its matches.
    raw.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
         INSERT INTO diagnostic_connections (
            user_id, device_id, sample_id, started_at_ms, ended_at_ms, domain,
            uploaded_bytes, downloaded_bytes, route_json, received_at_ms
         ) SELECT (SELECT id FROM users WHERE email = 'a@example.com'), 'd1',
                  printf('%08d', i), ?1 + i, ?1 + i, 'x.test', 1, 1,
                  CASE WHEN i % 10 = 0 THEN '[\"SG\"]' ELSE '[\"HK\"]' END, ?2
           FROM n",
        params![ended, now_ms()],
    )
    .unwrap();
    let many = ConnectionsQuery {
        route: Some("hk".into()),
        limit: 2,
        ..Default::default()
    };
    let first = page(&store, many.clone());
    assert_eq!(first.total, 54_000);
    let next = page(
        &store,
        ConnectionsQuery {
            cursor: first.next_cursor.clone(),
            ..many
        },
    );
    let ids: Vec<&str> = first
        .connections
        .iter()
        .chain(&next.connections)
        .map(|c| c.sample_id.as_str())
        .collect();
    assert_eq!(ids, ["00059999", "00059998", "00059997", "00059996"]);
}
