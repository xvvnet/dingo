//! The optional `route` chain on live `FlowRow`s: host bridge to `connections` event.

use dingo_core::service::realtime::{MAX_LIVE_CONNECTIONS_BYTES, build_connections_event};
use dingo_core::telemetry::{FlowTracker, MAX_SNAPSHOT_FLOWS};
use dingo_core::types::{FlowRow, HostResponse};
use serde_json::{Value, json};

const CHAIN: [&str; 3] = ["HK-01", "香港自动", "节点选择"];

fn reply(rows: Vec<Value>) -> HostResponse {
    HostResponse::from_json(&json!({ "state": "connected", "flows": rows }).to_string()).unwrap()
}

fn sent(flows: Vec<FlowRow>) -> (Value, usize) {
    let (_, json) = build_connections_event(flows, false);
    (serde_json::from_str(&json).unwrap(), json.len())
}

#[test]
fn three_level_chain_reaches_the_connections_event_in_order() {
    let flows = reply(vec![json!({ "id": "a", "route": CHAIN })]).flows;
    assert_eq!(flows[0].route, CHAIN);
    assert_eq!(sent(flows).0["flows"][0]["route"], json!(CHAIN));
}

#[test]
fn old_or_unacceptable_chains_keep_the_row_without_a_route() {
    let too_long = vec!["g"; 17];
    let flows = reply(vec![
        json!({ "id": "old" }),
        json!({ "id": "null", "route": null }),
        json!({ "id": "text", "route": "HK-01" }),
        json!({ "id": "mixed", "route": ["HK-01", 1] }),
        json!({ "id": "address", "route": ["HK-01", "10.0.0.1", "节点选择"] }),
        json!({ "id": "url", "route": ["HK-01", "https://example.com"] }),
        json!({ "id": "long", "route": ["x".repeat(129)] }),
        json!({ "id": "deep", "route": too_long }),
    ])
    .flows;
    assert_eq!(flows.len(), 8);
    let (event, _) = sent(flows);
    for row in event["flows"].as_array().unwrap() {
        assert!(row.get("route").is_none(), "{row}");
    }
}

#[test]
fn chains_count_towards_the_snapshot_byte_limit() {
    let hops: Vec<String> = (0..16)
        .map(|i| format!("{i:02}{}", "组".repeat(126)))
        .collect();
    let flows: Vec<FlowRow> = (0..128)
        .map(|i| FlowRow {
            id: format!("f{i}"),
            route: hops.clone(),
            ..FlowRow::default()
        })
        .collect();
    let (event, bytes) = sent(flows);
    assert!(bytes <= MAX_LIVE_CONNECTIONS_BYTES);
    assert_eq!(event["partial"], true);
    let rows = event["flows"].as_array().unwrap();
    assert!(!rows.is_empty() && rows.len() < 128);
    assert!(rows.iter().all(|r| r["route"] == json!(hops)));
}

#[test]
fn closed_flows_on_different_chains_are_never_compacted_together() {
    let rows: Vec<FlowRow> = (0..MAX_SNAPSHOT_FLOWS + 10)
        .map(|i| FlowRow {
            id: format!("f{i}"),
            started_at: 1_000,
            ended_at: 2_000,
            domain: "example.com".into(),
            outbound: "HK-01".into(),
            route: vec!["HK-01".into(), format!("group-{}", i % 2)],
            ..FlowRow::default()
        })
        .collect();
    let mut tracker = FlowTracker::new();
    tracker.ingest_connected(0, &rows, false, 3_000);
    let grouped: Vec<FlowRow> = tracker
        .snapshot()
        .into_iter()
        .filter(|r| r.count > 1)
        .collect();
    assert_eq!(grouped.len(), 2);
    assert_ne!(grouped[0].id, grouped[1].id);
    assert_ne!(grouped[0].route, grouped[1].route);
}
