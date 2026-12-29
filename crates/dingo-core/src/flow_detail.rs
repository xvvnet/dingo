//! Optional per-flow connection detail (`detail`) carried by `FlowRow` and `DiagnosticConnection`.
//!
//! Every field is optional and validated on its own: an unknown or malformed value is dropped
//! without rejecting the other fields or the row that carries them, so engines and servers of
//! different versions stay compatible. Unknown keys are never forwarded.
//!
//! `server/src/flow_detail.rs` applies the same rules on the receiving side; keep them in step.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

const STAGES: &[&str] = &["dns", "routing", "dial", "handshake", "relay"];
const REASONS: &[&str] = &[
    "noAvailableNodes",
    "dnsFailed",
    "connectionRefused",
    "connectionReset",
    "connectionClosed",
    "networkUnreachable",
    "tlsFailed",
    "authFailed",
    "timeout",
    "udpUnsupported",
    "writeFailed",
    "noResponse",
    "unknown",
];
const APP_PROTOCOLS: &[&str] = &["http", "tls", "https", "quic", "dns"];
const ROUTE_STATES: &[&str] = &["confirmed", "planned", "unresolved"];
const MAX_PROXY_PROTOCOL_CHARS: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl FlowDetail {
    /// Keep the valid fields of an arbitrary JSON value. `None` when nothing usable remains.
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        let text = |key: &str| object.get(key).and_then(Value::as_str);
        let one_of = |key: &str, allowed: &[&str]| {
            text(key).filter(|v| allowed.contains(v)).map(str::to_owned)
        };
        Self {
            success: object.get("success").and_then(Value::as_bool),
            stage: one_of("stage", STAGES),
            reason: one_of("reason", REASONS),
            port: object
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0),
            app_protocol: one_of("appProtocol", APP_PROTOCOLS),
            proxy_protocol: text("proxyProtocol").and_then(proxy_protocol),
            route_state: one_of("routeState", ROUTE_STATES),
            group: text("group").and_then(name),
            node: text("node").and_then(name),
        }
        .non_empty()
    }

    /// Revalidate a typed detail against the row's status. A blocked, failed or timed-out row
    /// never claims success.
    pub(crate) fn sanitize(&self, status: Option<&str>) -> Option<Self> {
        let mut clean = Self::from_value(&serde_json::to_value(self).ok()?)?;
        if matches!(status, Some("blocked" | "failed" | "timeout")) && clean.success == Some(true) {
            clean.success = None;
        }
        clean.non_empty()
    }

    /// The attributes without `success` / `reason`, for a row whose end was inferred locally
    /// (disconnect, or the flow vanished from a sample) rather than reported by the engine.
    pub(crate) fn without_outcome(mut self) -> Option<Self> {
        self.success = None;
        self.reason = None;
        self.non_empty()
    }

    fn non_empty(self) -> Option<Self> {
        (self != Self::default()).then_some(self)
    }
}

pub(crate) fn deserialize_lenient<'de, D>(deserializer: D) -> Result<Option<FlowDetail>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(FlowDetail::from_value(&Value::deserialize(deserializer)?))
}

fn proxy_protocol(raw: &str) -> Option<String> {
    let value = raw.to_ascii_lowercase();
    (value.len() <= MAX_PROXY_PROTOCOL_CHARS
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'+')
        }))
    .then_some(value)
}

/// A configured group or node name: no control characters, URLs, credentials or IP literals.
fn name(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) || raw.contains("://") || raw.contains('@') {
        return None;
    }
    let capped: String = raw
        .trim()
        .chars()
        .take(crate::types::MAX_FLOW_LABEL_CHARS)
        .collect();
    let value = capped.trim();
    let bare = value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(value);
    if value.is_empty() || bare.parse::<IpAddr>().is_ok() || value.parse::<SocketAddr>().is_ok() {
        return None;
    }
    Some(value.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::telemetry::FlowTracker;
    use crate::types::{DiagnosticConnection, FlowRow, HostResponse};

    fn row(id: &str, ended_at: u64, status: &str, detail: Value) -> FlowRow {
        serde_json::from_value(json!({
            "id": id, "startedAt": 1, "endedAt": ended_at, "domain": "a.example.com",
            "status": status, "detail": detail,
        }))
        .expect("row")
    }

    #[test]
    fn invalid_fields_are_dropped_without_losing_the_rest_or_the_row() {
        let reply = HostResponse::from_json(
            &json!({
                "state": "connected",
                "flows": [
                    {"id": "f1", "detail": {
                        "success": "yes", "stage": "dial", "reason": "password=hunter2",
                        "port": 70000, "appProtocol": "quic", "proxyProtocol": "1.2.3.4",
                        "routeState": "planned", "group": "https://u:p@example.com/sub",
                        "node": "10.0.0.1:443", "server": "secret.example.com"
                    }},
                    {"id": "f2", "detail": "text"},
                    {"id": "f3", "detail": {"port": 0}},
                    {"id": "f4"},
                ],
            })
            .to_string(),
        )
        .expect("reply");

        assert_eq!(reply.flows.len(), 4);
        assert_eq!(
            serde_json::to_value(&reply.flows[0].detail).unwrap(),
            json!({"stage": "dial", "appProtocol": "quic", "routeState": "planned"})
        );
        assert!(reply.flows[1..].iter().all(|r| r.detail.is_none()));
        assert!(
            !serde_json::to_string(&reply.flows[3])
                .unwrap()
                .contains("detail")
        );
    }

    #[test]
    fn diagnostic_samples_keep_detail_and_failed_ones_never_claim_success() {
        let sample: DiagnosticConnection = serde_json::from_value(json!({
            "id": "00000000-0000-4000-8000-000000000001", "startedAt": 1, "endedAt": 2,
            "domain": "a.example.com", "uploaded": 0, "downloaded": 0,
            "route": ["HK", "Proxy"], "status": "failed",
            "detail": {"success": true, "reason": "tlsFailed", "node": "HK 01", "port": 443},
        }))
        .expect("sample");
        let clean = sample.sanitize().expect("clean");
        assert_eq!(clean.route, ["HK", "Proxy"]);
        assert_eq!(
            serde_json::to_value(&clean.detail).unwrap(),
            json!({"reason": "tlsFailed", "node": "HK 01", "port": 443})
        );
    }

    #[test]
    fn inferred_closure_does_not_carry_an_outcome() {
        let mut tracker = FlowTracker::new();
        let live = row("f1", 0, "active", json!({"success": true, "port": 443}));
        tracker.ingest_connected(1, &[live], false, 10);
        tracker.finalize_active(20);

        let detail = tracker.snapshot()[0]
            .detail
            .clone()
            .expect("attributes stay");
        assert_eq!((detail.success, detail.port), (None, Some(443)));
    }

    #[test]
    fn reported_closure_replaces_detail_and_one_without_detail_keeps_only_attributes() {
        let mut tracker = FlowTracker::new();
        let live = |id| row(id, 0, "active", json!({"reason": "timeout", "port": 443}));
        tracker.ingest_connected(2, &[live("f1"), live("f2")], false, 10);
        tracker.ingest_connected(
            0,
            &[
                row("f1", 11, "closed", json!({"success": true})),
                row("f2", 11, "closed", Value::Null),
            ],
            false,
            11,
        );

        let mut rows = tracker.snapshot();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        let first = rows[0].detail.clone().expect("f1");
        assert_eq!(
            (first.success, first.reason, first.port),
            (Some(true), None, None)
        );
        let second = rows[1].detail.clone().expect("f2");
        assert_eq!(
            (second.success, second.reason, second.port),
            (None, None, Some(443))
        );
    }

    #[test]
    fn compaction_never_merges_rows_with_different_detail() {
        let mut tracker = FlowTracker::new();
        let total = crate::telemetry::MAX_SNAPSHOT_FLOWS + 10;
        let rows: Vec<FlowRow> = (0..total)
            .map(|i| {
                let success = i % 2 == 0;
                row(&format!("f{i}"), 2, "closed", json!({"success": success}))
            })
            .collect();
        tracker.ingest_connected(0, &rows, false, 3);

        let groups: Vec<FlowRow> = tracker
            .snapshot()
            .into_iter()
            .filter(|r| r.id.starts_with("grp:"))
            .collect();
        assert_eq!(groups.len(), 2);
        assert_ne!(
            groups[0].detail.as_ref().unwrap().success,
            groups[1].detail.as_ref().unwrap().success
        );
    }
}
