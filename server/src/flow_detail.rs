//! Validation of the optional per-flow `detail` object reported by clients.
//!
//! Lenient by field: an unknown or malformed value is dropped, never the sample that carries it,
//! so a newer client cannot have a whole batch rejected by this server. Unknown keys are never
//! stored. `crates/dingo-core/src/flow_detail.rs` applies the same rules on the sending side.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::store::sanitize_diagnostic_label;

pub const STAGES: &[&str] = &["dns", "routing", "dial", "handshake", "relay"];
pub const REASONS: &[&str] = &[
    "noAvailableNodes",
    "dnsFailed",
    "connectionRefused",
    "connectionReset",
    "networkUnreachable",
    "tlsFailed",
    "authFailed",
    "timeout",
    "udpUnsupported",
    "writeFailed",
    "noResponse",
    "unknown",
];
pub const APP_PROTOCOLS: &[&str] = &["http", "tls", "https", "quic", "dns"];
const ROUTE_STATES: &[&str] = &["confirmed", "planned", "unresolved"];
const MAX_PROXY_PROTOCOL_CHARS: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Keep the valid fields of an arbitrary JSON value. A blocked, failed or timed-out row never
    /// claims success. `None` when nothing usable remains.
    pub fn sanitize(value: &Value, status: Option<&str>) -> Option<Self> {
        let object = value.as_object()?;
        let text = |key: &str| object.get(key).and_then(Value::as_str);
        let one_of = |key: &str, allowed: &[&str]| {
            text(key).filter(|v| allowed.contains(v)).map(str::to_owned)
        };
        let failed = matches!(status, Some("blocked" | "failed" | "timeout"));
        let detail = Self {
            success: object
                .get("success")
                .and_then(Value::as_bool)
                .filter(|&ok| !(ok && failed)),
            stage: one_of("stage", STAGES),
            reason: one_of("reason", REASONS),
            port: object
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0),
            app_protocol: one_of("appProtocol", APP_PROTOCOLS),
            proxy_protocol: text("proxyProtocol").and_then(sanitize_proxy_protocol),
            route_state: one_of("routeState", ROUTE_STATES),
            group: text("group").and_then(|v| sanitize_diagnostic_label("group", v).ok()),
            node: text("node").and_then(|v| sanitize_diagnostic_label("node", v).ok()),
        };
        (detail != Self::default()).then_some(detail)
    }

    /// The status the Admin API reports: `success` only for a closed row the engine confirmed.
    /// Every other stored status, including a plain legacy `closed`, is returned unchanged.
    pub fn admin_status(status: Option<String>, detail: Option<&Self>) -> Option<String> {
        match status.as_deref() {
            Some("closed") if detail.and_then(|d| d.success) == Some(true) => {
                Some("success".to_owned())
            }
            _ => status,
        }
    }
}

/// A short protocol identifier such as `ss`, `trojan` or `hysteria2`; never a host or address.
pub fn sanitize_proxy_protocol(raw: &str) -> Option<String> {
    let value = raw.to_ascii_lowercase();
    (value.len() <= MAX_PROXY_PROTOCOL_CHARS
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'+')
        }))
    .then_some(value)
}
