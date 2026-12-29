//! Fixed, admin-requested device diagnostics.
//!
//! The request names one of a closed set of kinds and, for `node`, a node of the applied
//! configuration. It never carries a URL, address or script; the engine owns every target.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Most result rows kept from one probe.
pub const MAX_PROBE_ROWS: usize = 512;
/// Largest serialized result array, leaving room under the server's 192 KiB message cap.
pub const MAX_PROBE_RESULT_BYTES: usize = 128 * 1024;
pub const MAX_PROBE_NAME_CHARS: usize = 128;
pub const MAX_PROBE_ID_BYTES: usize = 64;
const MAX_PROBE_TOKEN_BYTES: usize = 32;
/// Integers above this are not exact in the admin UI.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeKind {
    /// Health information the engine already holds.
    Health,
    /// Latency of one configured node.
    Node,
    /// Latency of all configured nodes.
    All,
    /// The engine's fixed DNS check.
    Dns,
    /// The currently selected proxy.
    Current,
    /// The engine's bounded download speed test.
    Download,
}

impl ProbeKind {
    /// How long a device waits for its engine.
    pub const fn device_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Health | Self::Current => 7,
            Self::Node | Self::Dns => 15,
            Self::Download => 40,
            Self::All => 55,
        })
    }

    /// How long the server waits for the device, which includes the round trip.
    pub const fn server_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Health | Self::Current => 10,
            Self::Node | Self::Dns => 20,
            Self::Download => 45,
            Self::All => 60,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeRequest {
    pub id: String,
    /// The configuration revision the device must be running.
    pub revision: u64,
    pub kind: ProbeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl ProbeRequest {
    /// A node is required for `node` and refused for every other kind.
    pub fn is_valid(&self) -> bool {
        !self.id.is_empty()
            && self.id.len() <= MAX_PROBE_ID_BYTES
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && self.revision > 0
            && self.node.is_some() == (self.kind == ProbeKind::Node)
            && self.node.as_deref().is_none_or(is_probe_name)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// Unix time in milliseconds.
    #[serde(default)]
    pub checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProbeRow {
    /// Drop text that is not a plain name or token, and clamp numbers.
    pub fn sanitize(self) -> Self {
        let name = |v: Option<String>| v.filter(|v| is_probe_name(v));
        let token = |v: Option<String>| v.filter(|v| is_probe_token(v));
        let number = |v: Option<u64>| v.map(|v| v.min(MAX_SAFE_INTEGER));
        Self {
            node: name(self.node),
            group: name(self.group),
            protocol: token(self.protocol),
            ok: self.ok,
            latency_ms: number(self.latency_ms),
            checked_at: self.checked_at.min(MAX_SAFE_INTEGER),
            bytes: number(self.bytes),
            duration_ms: number(self.duration_ms),
            reason: token(self.reason),
        }
    }
}

/// The engine's answer to one [`ProbeRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub id: String,
    #[serde(default)]
    pub results: Vec<ProbeRow>,
}

/// Sanitize rows and keep them within [`MAX_PROBE_ROWS`] and [`MAX_PROBE_RESULT_BYTES`].
pub fn sanitize_probe_rows(rows: Vec<ProbeRow>) -> Vec<ProbeRow> {
    let mut used = 2usize;
    rows.into_iter()
        .take(MAX_PROBE_ROWS)
        .map(ProbeRow::sanitize)
        .take_while(|row| {
            used += serde_json::to_vec(row).map_or(MAX_PROBE_RESULT_BYTES, |v| v.len() + 1);
            used <= MAX_PROBE_RESULT_BYTES
        })
        .collect()
}

/// Why a device could not run a probe. These are the only values sent to the server.
pub const PROBE_ERRORS: &[&str] = &[
    "unsupported",
    "busy",
    "timeout",
    "revision",
    "inactive",
    "unknownNode",
    "failed",
];

/// Reduce a host or engine error to one of [`PROBE_ERRORS`].
pub fn probe_error(raw: &str) -> &'static str {
    if let Some(known) = PROBE_ERRORS.iter().find(|known| **known == raw) {
        return known;
    }
    // Hosts that predate probes reject the action by name.
    if raw.starts_with("Unsupported host action") || raw.starts_with("Unexpected field") {
        "unsupported"
    } else {
        "failed"
    }
}

fn is_probe_name(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_PROBE_NAME_CHARS
        && !value.chars().any(char::is_control)
        && !value.contains("://")
}

fn is_probe_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROBE_TOKEN_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_is_required_for_node_probes_only() {
        let request = |kind, node: Option<&str>| ProbeRequest {
            id: "a1".into(),
            revision: 1,
            kind,
            node: node.map(str::to_owned),
        };
        assert!(request(ProbeKind::Node, Some("HK 1")).is_valid());
        assert!(request(ProbeKind::All, None).is_valid());
        assert!(!request(ProbeKind::Node, None).is_valid());
        assert!(!request(ProbeKind::Dns, Some("HK 1")).is_valid());
        assert!(!request(ProbeKind::Node, Some("https://example.com")).is_valid());
        assert!(
            serde_json::from_str::<ProbeRequest>(
                r#"{"id":"a","revision":1,"kind":"dns","url":"x"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn rows_are_sanitized_and_bounded() {
        let row = ProbeRow {
            node: Some("x".repeat(MAX_PROBE_NAME_CHARS)),
            reason: Some("Get https://u:p@example.com failed".into()),
            latency_ms: Some(u64::MAX),
            ..ProbeRow::default()
        };
        let rows = sanitize_probe_rows(vec![row; 2000]);
        assert!(!rows.is_empty() && rows.len() <= MAX_PROBE_ROWS);
        assert!(serde_json::to_vec(&rows).unwrap().len() <= MAX_PROBE_RESULT_BYTES);
        assert_eq!(rows[0].reason, None);
        assert_eq!(rows[0].latency_ms, Some(MAX_SAFE_INTEGER));
    }
}
