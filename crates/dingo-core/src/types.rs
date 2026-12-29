use crate::probe::{ProbeRequest, ProbeResult};
use serde::{Deserialize, Serialize};

pub use crate::flow_detail::FlowDetail;

/// Tunnel lifecycle state exposed to the frontend and returned by the Apple host bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

/// Correlation id echoed by every control-plane response. Zero means that the caller did not
/// provide a request id.
pub type ControlRequestId = u64;

/// Stable machine-readable classification for a control-plane failure. The human-readable
/// `error` field remains available for existing callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ControlErrorKind {
    InvalidRequest,
    Unconfigured,
    Unauthorized,
    Revoked,
    Expired,
    StaleSession,
    Cancelled,
    Network,
    Server,
    Engine,
    Internal,
}

impl ControlErrorKind {
    /// Every kind in `DingoTunnelErrorKind` C-code order (code = index + 1).
    pub const ALL: [Self; 11] = [
        Self::InvalidRequest,
        Self::Unconfigured,
        Self::Unauthorized,
        Self::Revoked,
        Self::Expired,
        Self::StaleSession,
        Self::Cancelled,
        Self::Network,
        Self::Server,
        Self::Engine,
        Self::Internal,
    ];

    pub fn retryable(self) -> bool {
        matches!(self, Self::Network | Self::Server | Self::Engine)
    }

    /// Canonical camelCase wire spelling (identical to the serde representation).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalidRequest",
            Self::Unconfigured => "unconfigured",
            Self::Unauthorized => "unauthorized",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::StaleSession => "staleSession",
            Self::Cancelled => "cancelled",
            Self::Network => "network",
            Self::Server => "server",
            Self::Engine => "engine",
            Self::Internal => "internal",
        }
    }

    /// Normalizes a provider/host supplied `errorKind`: only exact canonical spellings are
    /// accepted. Anything else (unknown, differently cased, empty) yields `None` so callers fall
    /// back to [`classify_control_error`] instead of failing the whole reply.
    pub fn from_wire(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }
}

/// Lenient `errorKind` reader for replies from the Apple/Windows hosts and Packet Tunnel
/// providers: unknown or mistyped values (including kinds from newer peers) are dropped.
fn deserialize_lenient_error_kind<'de, D>(
    deserializer: D,
) -> Result<Option<ControlErrorKind>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .and_then(ControlErrorKind::from_wire))
}

/// Classify a user-facing control-plane error without requiring each platform bridge to maintain
/// its own string matching table.
pub fn classify_control_error(message: &str) -> ControlErrorKind {
    let lower = message.to_ascii_lowercase();
    if lower.contains("invalid request") || lower.contains("missing ipc") {
        ControlErrorKind::InvalidRequest
    } else if lower.contains("not configured") || lower.contains("server url") {
        ControlErrorKind::Unconfigured
    } else if lower.contains("unauthorized") || lower.contains("invalid email") {
        ControlErrorKind::Unauthorized
    } else if lower.contains("revoked") || lower.contains("session expired") {
        ControlErrorKind::Revoked
    } else if lower.contains("expired") {
        ControlErrorKind::Expired
    } else if lower.contains("stale session") || lower.contains("session changed") {
        ControlErrorKind::StaleSession
    } else if lower.contains("cancel") || lower.contains("stopping") {
        ControlErrorKind::Cancelled
    } else if lower.contains("network")
        || lower.contains("timed out")
        || lower.contains("dns")
        || lower.contains("tls")
        || lower.contains("connection")
    {
        ControlErrorKind::Network
    } else if lower.contains("http ") || lower.contains("server rejected") {
        ControlErrorKind::Server
    } else if lower.contains("engine") || lower.contains("tunnel reload") {
        ControlErrorKind::Engine
    } else {
        ControlErrorKind::Internal
    }
}

/// What a failed configuration update was working on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ConfigResource {
    Config,
    RuleProvider,
    ProxyProvider,
    GeoData,
}

/// Where a configuration update failed. Always taken from the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ConfigStage {
    Fetch,
    Verify,
    Apply,
    Store,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ConfigReason {
    Network,
    Timeout,
    Tls,
    Server,
    Invalid,
    Signature,
    Expired,
    Outdated,
    Device,
    TooLarge,
    Permission,
    Unsupported,
    FileMissing,
    Unknown,
}

/// Summaries that only the tunnel engine writes when it rejects a configuration. A failed
/// connect is reported only on a positive match, so cancellations, denied VPN permission and
/// dropped connections never read as configuration errors.
const ENGINE_CONFIG_ERRORS: &[&str] = &[
    "engine start failed",
    "engine reload failed",
    "invalid config: stage=",
    "config patch failed: stage=",
    "configuration validation failed",
    "failed to patch configuration yaml",
    "failed to build meow configuration",
    "invalid tcp-idle-timeout",
];

/// Sanitized `config.failed` diagnostics. Only closed enum values: the raw error text is
/// inspected on this device and never leaves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ConfigFailure {
    pub resource: ConfigResource,
    pub stage: ConfigStage,
    pub reason: ConfigReason,
}

impl ConfigFailure {
    /// The failure behind a connect attempt, or `None` when the engine did not reject it.
    pub fn engine_start(message: &str) -> Option<Self> {
        let lower = message.to_ascii_lowercase();
        ENGINE_CONFIG_ERRORS
            .iter()
            .any(|summary| lower.contains(summary))
            .then(|| Self::classify(ConfigStage::Apply, message))
    }

    pub fn classify(stage: ConfigStage, message: &str) -> Self {
        // URL text (hosts, paths, queries) must not steer the classification.
        let lower = message
            .to_ascii_lowercase()
            .split_whitespace()
            .filter(|word| !word.contains("://"))
            .collect::<Vec<_>>()
            .join(" ");
        let has = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));

        // Redacted engine errors name their own `resource=` and `reason=` tokens.
        let token = |key: &str| {
            lower.split_whitespace().find_map(|word| {
                word.strip_prefix(key)
                    .map(|value| value.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()))
            })
        };

        // Only the engine reload touches anything besides the configuration itself.
        let resource = if stage != ConfigStage::Apply {
            ConfigResource::Config
        } else if let Some(resource) = token("resource=") {
            match resource {
                "rule-provider" => ConfigResource::RuleProvider,
                "proxy-provider" => ConfigResource::ProxyProvider,
                "geoip" | "geosite" | "asn-mmdb" => ConfigResource::GeoData,
                _ => ConfigResource::Config,
            }
        } else if has(&["rule provider", "rule-provider", "rule set", "ruleset"]) {
            ConfigResource::RuleProvider
        } else if has(&["proxy provider", "proxy-provider"]) {
            ConfigResource::ProxyProvider
        } else if has(&["geoip", "geosite", "geodata", "mmdb"]) {
            ConfigResource::GeoData
        } else {
            ConfigResource::Config
        };
        let reason = if let Some(reason) = token("reason=") {
            match reason {
                "timeout" => ConfigReason::Timeout,
                "tls" => ConfigReason::Tls,
                "network" => ConfigReason::Network,
                "permission" => ConfigReason::Permission,
                "unsupported" => ConfigReason::Unsupported,
                "file-missing" => ConfigReason::FileMissing,
                "parse" | "invalid-value" | "missing-field" | "unknown-reference"
                | "reference-cycle" | "duplicate" => ConfigReason::Invalid,
                _ => ConfigReason::Unknown,
            }
        } else if has(&["signature", "public key"]) {
            ConfigReason::Signature
        } else if has(&["older than"]) {
            ConfigReason::Outdated
        } else if has(&["different device", "does not match this device"]) {
            ConfigReason::Device
        } else if has(&["certificate", "tls", "x509"]) {
            ConfigReason::Tls
        } else if has(&["expired"]) {
            ConfigReason::Expired
        } else if has(&["timed out", "timeout", "deadline exceeded"]) {
            ConfigReason::Timeout
        } else if has(&["no such file", "os error 2)"]) {
            ConfigReason::FileMissing
        } else if has(&["unsupported", "not supported", "unknown variant"]) {
            ConfigReason::Unsupported
        } else if has(&["permission", "denied"]) {
            ConfigReason::Permission
        } else if has(&["maximum allowed size", "too large"]) {
            ConfigReason::TooLarge
        } else if has(&["http ", "status code", "server rejected"]) {
            ConfigReason::Server
        } else if has(&[
            "network",
            "connection",
            "dns",
            "no such host",
            "unreachable",
        ]) {
            ConfigReason::Network
        } else if has(&[
            "invalid",
            "parse",
            "unmarshal",
            "yaml",
            "empty",
            "malformed",
        ]) {
            ConfigReason::Invalid
        } else {
            ConfigReason::Unknown
        };
        Self {
            resource,
            stage,
            reason,
        }
    }

    /// A control-plane request failure; the typed error settles the reason where it can.
    pub fn fetch(error: &crate::api::ApiError) -> Self {
        use crate::api::ApiError;
        let mut failure = Self::classify(ConfigStage::Fetch, &error.user_message());
        match error {
            ApiError::HttpStatus { .. } => failure.reason = ConfigReason::Server,
            ApiError::Protocol(_) => failure.reason = ConfigReason::Invalid,
            ApiError::Network(_) if failure.reason == ConfigReason::Unknown => {
                failure.reason = ConfigReason::Network;
            }
            _ => {}
        }
        failure
    }
}

/// Shared status shape used by the native bridge and the Packet Tunnel C ABI. Its fields are
/// deliberately compatible with `Snapshot` and the existing Apple IPC status object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlPlaneStatus {
    pub request_id: ControlRequestId,
    pub session_epoch: u64,
    pub state: TunnelState,
    pub uploaded: u64,
    pub downloaded: u64,
    pub connected_at: Option<u64>,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ControlErrorKind>,
}

impl ControlPlaneStatus {
    pub fn error(
        request_id: ControlRequestId,
        session_epoch: u64,
        message: impl Into<String>,
    ) -> Self {
        let message = message.into();
        Self {
            request_id,
            session_epoch,
            state: TunnelState::Error,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            revision: 0,
            expires_at: None,
            error_kind: Some(classify_control_error(&message)),
            error: Some(message),
        }
    }
}

/// Aggregated traffic bytes for one UTC hour starting at `at` (UTC epoch milliseconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hour {
    pub at: u64,
    pub uploaded: u64,
    pub downloaded: u64,
}

fn default_flow_count() -> u64 {
    1
}

/// One live (`ended_at == 0`) or closed (`ended_at > 0`) flow row, or a compacted group
/// of identical closed flows (`count > 1`). Local-only UI telemetry (and bounded live active
/// snapshot when watched by admin), never written to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRow {
    pub id: String,
    #[serde(default)]
    pub started_at: u64,
    #[serde(default)]
    pub ended_at: u64,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub outbound: String,
    /// Full proxy chain, leaf first (node, then each enclosing group), as in diagnostics.
    /// Older engines omit it.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_route"
    )]
    pub route: Vec<String>,
    #[serde(default)]
    pub uploaded: u64,
    #[serde(default)]
    pub downloaded: u64,
    #[serde(default = "default_flow_count")]
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::flow_detail::deserialize_lenient"
    )]
    pub detail: Option<FlowDetail>,
}

impl Default for FlowRow {
    fn default() -> Self {
        Self {
            id: String::new(),
            started_at: 0,
            ended_at: 0,
            domain: String::new(),
            rule: String::new(),
            policy: String::new(),
            outbound: String::new(),
            route: Vec::new(),
            uploaded: 0,
            downloaded: 0,
            count: 1,
            network: None,
            status: None,
            latency_ms: None,
            detail: None,
        }
    }
}

/// Maximum character length permitted for flow labels (`rule`, `policy`, `outbound`, `id`).
pub const MAX_FLOW_LABEL_CHARS: usize = 128;

impl FlowRow {
    /// Sanitize a `FlowRow` received from the host bridge so secrets, URLs, IP literals,
    /// control characters, or invalid timestamps never enter local flow history or the UI.
    /// Returns `None` if the row lacks a valid non-empty `id`.
    pub fn sanitize(&self) -> Option<Self> {
        let id = sanitize_flow_id(&self.id)?;
        let started_at = self.started_at;
        let ended_at = if self.ended_at > 0 {
            self.ended_at.max(started_at)
        } else {
            0
        };
        let domain = sanitize_flow_domain(&self.domain);
        let rule = sanitize_flow_label(&self.rule);
        let raw_policy = sanitize_flow_label(&self.policy);
        let policy = if raw_policy.is_empty() {
            rule.clone()
        } else {
            raw_policy
        };
        let outbound = sanitize_flow_label(&self.outbound);
        let route = sanitize_flow_route(&self.route);
        let network = self.network.as_deref().and_then(sanitize_flow_network);
        let status = self
            .status
            .as_deref()
            .and_then(|s| sanitize_flow_status(s, ended_at == 0));
        let latency_ms = self.latency_ms.filter(|&ms| i64::try_from(ms).is_ok());
        let detail = self
            .detail
            .as_ref()
            .and_then(|d| d.sanitize(status.as_deref()));

        Some(Self {
            id,
            started_at,
            ended_at,
            domain,
            rule,
            policy,
            outbound,
            route,
            uploaded: self.uploaded,
            downloaded: self.downloaded,
            count: self.count.max(1),
            network,
            status,
            latency_ms,
            detail,
        })
    }

    pub fn is_active(&self) -> bool {
        self.ended_at == 0
    }

    /// Ordering timestamp used for recency sorting and windowing.
    pub fn recency_ts(&self) -> u64 {
        if self.ended_at > 0 {
            self.ended_at
        } else {
            self.started_at
        }
    }
}

/// A malformed `route` is ignored rather than costing the whole row.
fn deserialize_lenient_route<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

fn sanitize_flow_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.chars().count() > MAX_FLOW_LABEL_CHARS
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_flow_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Prefer strict hostname validation; blank out IPs, URLs, ports, credentials, or control chars.
    sanitize_diagnostic_domain(trimmed).unwrap_or_default()
}

fn is_ip_or_socket_literal(raw: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};

    if raw.parse::<IpAddr>().is_ok() || raw.parse::<SocketAddr>().is_ok() {
        return true;
    }
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.parse::<IpAddr>().is_ok())
}

fn sanitize_flow_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('@')
        || is_ip_or_socket_literal(trimmed)
    {
        return String::new();
    }
    trimmed
        .chars()
        .take(MAX_FLOW_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Same hop rules as diagnostics, with the flow label length. Dropped whole when any hop is
/// unacceptable: a shortened chain would name another path.
fn sanitize_flow_route(raw: &[String]) -> Vec<String> {
    if raw.len() > MAX_DIAGNOSTIC_ROUTE_HOPS {
        return Vec::new();
    }
    raw.iter()
        .map(|hop| {
            let label = hop.trim();
            (!label.is_empty()
                && label.chars().count() <= MAX_FLOW_LABEL_CHARS
                && !hop.chars().any(char::is_control)
                && !label.contains("://")
                && !label.contains('@')
                && !is_ip_or_socket_literal(label))
            .then(|| label.to_owned())
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

fn sanitize_flow_network(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Some("tcp".to_owned()),
        "udp" => Some("udp".to_owned()),
        _ => None,
    }
}

fn sanitize_flow_status(raw: &str, allow_active: bool) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "active" if allow_active => Some("active".to_owned()),
        "closed" => Some("closed".to_owned()),
        "blocked" => Some("blocked".to_owned()),
        "failed" => Some("failed".to_owned()),
        "timeout" => Some("timeout".to_owned()),
        _ => None,
    }
}

fn sanitize_diagnostic_label(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) || raw.contains("://") || raw.contains('@') {
        return None;
    }
    let cleaned = raw.trim();
    if cleaned.is_empty() || is_ip_or_socket_literal(cleaned) {
        return None;
    }
    let capped: String = cleaned.chars().take(MAX_FLOW_LABEL_CHARS).collect();
    let final_str = capped.trim();
    if final_str.is_empty() || is_ip_or_socket_literal(final_str) {
        return None;
    }
    Some(final_str.to_owned())
}

/// Read-only snapshot returned from `Dingo.request(...)` to the TSX layer.
///
/// Never contains secrets, tokens, passwords, or raw YAML configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    #[serde(default)]
    pub request_id: ControlRequestId,
    #[serde(default)]
    pub session_epoch: u64,
    pub configured: bool,
    pub account: Option<String>,
    pub state: TunnelState,
    pub uploaded: u64,
    pub downloaded: u64,
    pub connected_at: Option<u64>,
    pub revision: u64,
    pub reporting: bool,
    pub diagnostics: bool,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ControlErrorKind>,
    #[serde(default)]
    pub active_tcp: u64,
    #[serde(default)]
    pub hours: Vec<Hour>,
    #[serde(default)]
    pub flows: Vec<FlowRow>,
    #[serde(default)]
    pub partial: bool,
}

impl Snapshot {
    pub fn disconnected(configured: bool) -> Self {
        Self {
            request_id: 0,
            session_epoch: 0,
            configured,
            account: None,
            state: TunnelState::Disconnected,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            revision: 0,
            reporting: false,
            diagnostics: false,
            error: None,
            error_kind: None,
            active_tcp: 0,
            hours: Vec::new(),
            flows: Vec::new(),
            partial: false,
        }
    }

    pub fn error_snapshot(configured: bool, message: impl Into<String>) -> Self {
        let message = message.into();
        let mut s = Self::disconnected(configured);
        s.error_kind = Some(classify_control_error(&message));
        s.error = Some(message);
        s
    }

    /// Translate only the user-facing `error` field for `locale` at the display boundary.
    pub fn localize_error(&mut self, locale: crate::i18n::Locale) {
        if let Some(err) = self.error.as_deref() {
            self.error = Some(crate::i18n::localize_error(err, locale));
        }
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"requestId":0,"sessionEpoch":0,"configured":false,"account":null,"state":"error","uploaded":0,"downloaded":0,"connectedAt":null,"revision":0,"reporting":false,"diagnostics":false,"error":"Failed to serialize Dingo snapshot.","errorKind":"internal","activeTcp":0,"hours":[],"flows":[],"partial":false}"#
                .to_owned()
        })
    }
}

/// Request payload passed from JS (`Dingo.request(json)`).
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum ClientRequest {
    Status,
    Login { email: String, password: String },
    Connect,
    Disconnect,
    Sync,
    Logout,
    Reporting { enabled: bool },
    Diagnostics { enabled: bool },
}

/// One ended diagnostic connection sample passed from Apple host bridge
/// to `POST /v1/diagnostics`. Never returned to JavaScript or written to disk.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticConnection {
    pub id: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub domain: String,
    pub uploaded: u64,
    pub downloaded: u64,
    #[serde(default)]
    pub route: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::flow_detail::deserialize_lenient"
    )]
    pub detail: Option<FlowDetail>,
}

/// Wire request body for `POST /v1/diagnostics`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsApiRequest<'a> {
    pub connections: &'a [DiagnosticConnection],
}

/// Maximum number of route hops permitted per diagnostic sample.
pub const MAX_DIAGNOSTIC_ROUTE_HOPS: usize = 16;
/// Maximum character length permitted per diagnostic route hop label. History and live flows share
/// one bound: a shorter one here would discard the whole sample of a chain that was shown live.
pub const MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS: usize = MAX_FLOW_LABEL_CHARS;

impl DiagnosticConnection {
    /// Validate and normalize a single ended diagnostic entry to ensure only the allowed fields
    /// (valid UUID, positive monotonic timestamps, bare ASCII hostname without IP/port/URL/path,
    /// byte counts, clean route labels, and allowlisted optional metadata) are ever transmitted
    /// to `/v1/diagnostics`. Returns `None` if the entry is unended or contains disallowed values.
    pub fn sanitize(&self) -> Option<Self> {
        let parsed_id = uuid::Uuid::parse_str(self.id.trim()).ok()?;
        if self.ended_at == 0 || self.ended_at < self.started_at {
            return None;
        }
        // Server enforces i64 range on timestamps and byte counts.
        if i64::try_from(self.started_at).is_err()
            || i64::try_from(self.ended_at).is_err()
            || i64::try_from(self.uploaded).is_err()
            || i64::try_from(self.downloaded).is_err()
        {
            return None;
        }

        // `/v1/diagnostics` strictly accepts ended samples only.
        if let Some(raw_status) = self.status.as_deref()
            && !raw_status.chars().any(char::is_control)
            && raw_status.trim().eq_ignore_ascii_case("active")
        {
            return None;
        }

        let domain = sanitize_diagnostic_domain(&self.domain)?;
        let route = sanitize_diagnostic_route(&self.route)?;
        let rule = self.rule.as_deref().and_then(sanitize_diagnostic_label);
        let policy = self.policy.as_deref().and_then(sanitize_diagnostic_label);
        let outbound = self.outbound.as_deref().and_then(sanitize_diagnostic_label);
        let network = self.network.as_deref().and_then(sanitize_flow_network);
        let status = self
            .status
            .as_deref()
            .and_then(|s| sanitize_flow_status(s, false));
        let latency_ms = self.latency_ms.filter(|&ms| i64::try_from(ms).is_ok());
        let detail = self
            .detail
            .as_ref()
            .and_then(|d| d.sanitize(status.as_deref()));

        Some(Self {
            id: parsed_id.hyphenated().to_string(),
            started_at: self.started_at,
            ended_at: self.ended_at,
            domain,
            uploaded: self.uploaded,
            downloaded: self.downloaded,
            route,
            rule,
            policy,
            outbound,
            network,
            status,
            latency_ms,
            detail,
        })
    }
}

fn sanitize_diagnostic_domain(raw: &str) -> Option<String> {
    use std::net::IpAddr;

    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b':' | b'/' | b'?' | b'#' | b'@' | b'%' | b'\\' | b'[' | b']'
            )
    }) {
        return None;
    }

    let lowered = raw.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }

    let mut has_alpha = false;
    let mut all_numeric_or_hex = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        let is_hex_num = label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let is_dec_num = label.bytes().all(|b| b.is_ascii_digit());
        if !is_hex_num && !is_dec_num {
            all_numeric_or_hex = false;
        }
        for b in label.bytes() {
            if b.is_ascii_lowercase() {
                has_alpha = true;
            } else if !b.is_ascii_digit() && b != b'-' {
                return None;
            }
        }
    }

    if !has_alpha || all_numeric_or_hex {
        return None;
    }

    Some(trimmed.to_owned())
}

fn sanitize_diagnostic_route(raw: &[String]) -> Option<Vec<String>> {
    if raw.len() > MAX_DIAGNOSTIC_ROUTE_HOPS {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    for label in raw {
        if label.chars().any(char::is_control) || label.contains("://") || label.contains('@') {
            return None;
        }
        let cleaned = label.trim();
        if cleaned.is_empty() || cleaned.chars().count() > MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS {
            return None;
        }
        if is_ip_or_socket_literal(cleaned) {
            return None;
        }
        out.push(cleaned.to_owned());
    }
    Some(out)
}

/// Restricted action enum for [`HostRequest`], matching the camelCase wire contract shared
/// across Apple (`dingo_host_request`) and Windows (`\\.\pipe\Dingo.Host.v1`) host bridges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HostAction {
    Status,
    Traffic,
    Connect,
    Disconnect,
    Reload,
    Probe,
}

impl HostAction {
    pub const ALL: [Self; 6] = [
        Self::Status,
        Self::Traffic,
        Self::Connect,
        Self::Disconnect,
        Self::Reload,
        Self::Probe,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Traffic => "traffic",
            Self::Connect => "connect",
            Self::Disconnect => "disconnect",
            Self::Reload => "reload",
            Self::Probe => "probe",
        }
    }
}

impl std::fmt::Display for HostAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the engine downloads rule sets and GEOIP/ASN/GeoSite files from. A device setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineResourceSource {
    /// Through the signed-in instance's `/v1/resources/proxy`.
    #[default]
    Dingo,
    /// Straight from the origin.
    Direct,
}

impl EngineResourceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dingo => "dingo",
            Self::Direct => "direct",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "dingo" => Ok(Self::Dingo),
            "direct" => Ok(Self::Direct),
            _ => Err("Engine resource source must be 'dingo' or 'direct'.".to_owned()),
        }
    }
}

/// The source with what the engine needs to use it. Lives in memory and local host IPC only:
/// never persisted, never in a response, redacted in `Debug` and overwritten on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostResourceSource {
    pub source: EngineResourceSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl HostResourceSource {
    /// Direct downloads need no server, so they never carry the token.
    pub fn new(source: EngineResourceSource, server_url: &str, token: &str) -> Self {
        let dingo = source == EngineResourceSource::Dingo;
        Self {
            source,
            server_url: dingo.then(|| server_url.to_owned()),
            token: dingo.then(|| token.to_owned()),
        }
    }
}

impl std::fmt::Debug for HostResourceSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostResourceSource")
            .field("source", &self.source)
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

impl Drop for HostResourceSource {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Request sent to `dingo_host_request` (ObjC/Swift host bridge or Windows named pipe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<ControlRequestId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_epoch: Option<u64>,
    pub action: HostAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// On connect and reload, and on the status request that applies a changed setting or token
    /// to a running engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_source: Option<HostResourceSource>,
    /// Only on [`HostAction::Probe`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeRequest>,
}

impl HostRequest {
    pub fn probe(probe: ProbeRequest) -> Self {
        Self {
            action: HostAction::Probe,
            diagnostics: None,
            probe: Some(probe),
            ..Self::status(false)
        }
    }

    pub fn traffic() -> Self {
        Self {
            action: HostAction::Traffic,
            diagnostics: None,
            ..Self::status(false)
        }
    }

    pub fn status(diagnostics: bool) -> Self {
        Self {
            request_id: None,
            session_epoch: None,
            action: HostAction::Status,
            yaml: None,
            revision: None,
            diagnostics: Some(diagnostics),
            expires_at: None,
            resource_source: None,
            probe: None,
        }
    }

    pub fn status_with_renewal(
        diagnostics: bool,
        revision: Option<u64>,
        expires_at: Option<u64>,
    ) -> Self {
        let (rev, exp) = match (revision, expires_at) {
            (Some(r), Some(e)) if r > 0 && e > 0 => (Some(r), Some(e)),
            _ => (None, None),
        };
        Self {
            request_id: None,
            session_epoch: None,
            action: HostAction::Status,
            yaml: None,
            revision: rev,
            diagnostics: Some(diagnostics),
            expires_at: exp,
            resource_source: None,
            probe: None,
        }
    }

    pub fn connect(yaml: String, revision: u64, diagnostics: bool, expires_at: u64) -> Self {
        Self {
            request_id: None,
            session_epoch: None,
            action: HostAction::Connect,
            yaml: Some(yaml),
            revision: Some(revision),
            diagnostics: Some(diagnostics),
            expires_at: (expires_at > 0).then_some(expires_at),
            resource_source: None,
            probe: None,
        }
    }

    pub fn disconnect() -> Self {
        Self {
            request_id: None,
            session_epoch: None,
            action: HostAction::Disconnect,
            yaml: None,
            revision: None,
            diagnostics: None,
            expires_at: None,
            resource_source: None,
            probe: None,
        }
    }

    pub fn reload(yaml: String, revision: u64, diagnostics: bool, expires_at: u64) -> Self {
        Self {
            request_id: None,
            session_epoch: None,
            action: HostAction::Reload,
            yaml: Some(yaml),
            revision: Some(revision),
            diagnostics: Some(diagnostics),
            expires_at: (expires_at > 0).then_some(expires_at),
            resource_source: None,
            probe: None,
        }
    }
}

fn deserialize_diagnostic_connections<'de, D>(
    deserializer: D,
) -> Result<Vec<DiagnosticConnection>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw_items: Vec<serde_json::Value> =
        Option::<Vec<serde_json::Value>>::deserialize(deserializer)?.unwrap_or_default();
    let mut out = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        if let Ok(parsed) = serde_json::from_value::<DiagnosticConnection>(item)
            && let Some(clean) = parsed.sanitize()
        {
            out.push(clean);
        }
    }
    Ok(out)
}

fn deserialize_flow_rows<'de, D>(deserializer: D) -> Result<Vec<FlowRow>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw_items: Vec<serde_json::Value> =
        Option::<Vec<serde_json::Value>>::deserialize(deserializer)?.unwrap_or_default();
    let mut out = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        if let Ok(parsed) = serde_json::from_value::<FlowRow>(item)
            && let Some(clean) = parsed.sanitize()
        {
            out.push(clean);
        }
    }
    Ok(out)
}

/// Response returned by `dingo_host_request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostResponse {
    /// Monotonic milliseconds at the counter read. Only present on fresh traffic replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled_at: Option<u64>,
    #[serde(default)]
    pub request_id: ControlRequestId,
    #[serde(default)]
    pub session_epoch: u64,
    pub state: TunnelState,
    #[serde(default)]
    pub uploaded: u64,
    #[serde(default)]
    pub downloaded: u64,
    #[serde(default)]
    pub connected_at: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient_error_kind"
    )]
    pub error_kind: Option<ControlErrorKind>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, deserialize_with = "deserialize_diagnostic_connections")]
    pub connections: Vec<DiagnosticConnection>,
    #[serde(default)]
    pub active_tcp: u64,
    #[serde(default, deserialize_with = "deserialize_flow_rows")]
    pub flows: Vec<FlowRow>,
    #[serde(default)]
    pub partial: bool,
    /// Only in the reply to [`HostAction::Probe`]. A failed probe sets `error` to one of
    /// [`crate::probe::PROBE_ERRORS`] instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_result: Option<ProbeResult>,
}

impl Default for HostResponse {
    fn default() -> Self {
        Self {
            sampled_at: None,
            request_id: 0,
            session_epoch: 0,
            state: TunnelState::Disconnected,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            error: None,
            error_kind: None,
            revision: 0,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            partial: false,
            probe_result: None,
        }
    }
}

/// Maximum sanitized live flow rows accepted from one host/provider `status` reply.
pub const MAX_STATUS_FLOW_ROWS: usize = 128;
/// Maximum serialized JSON bytes of the `flows` array accepted from one reply (192 KiB).
pub const MAX_STATUS_FLOW_BYTES: usize = 192 * 1024;

impl HostResponse {
    /// Desktop hosts supply local history under their own transport limits.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// Keeps at most [`MAX_STATUS_FLOW_ROWS`] rows / [`MAX_STATUS_FLOW_BYTES`] of serialized
    /// flows, marking the reply `partial` when rows were dropped.
    pub fn from_ios_json(raw: &str) -> Result<Self, serde_json::Error> {
        let mut response = Self::from_json(raw)?;
        let mut used = 2usize; // "[]"
        let mut keep = 0usize;
        for row in response.flows.iter().take(MAX_STATUS_FLOW_ROWS) {
            let Ok(row_bytes) = serde_json::to_vec(row).map(|v| v.len()) else {
                break;
            };
            let added = row_bytes + usize::from(keep > 0);
            if used + added > MAX_STATUS_FLOW_BYTES {
                break;
            }
            used += added;
            keep += 1;
        }
        if keep < response.flows.len() {
            response.flows.truncate(keep);
            response.partial = true;
        }
        Ok(response)
    }

    /// Whether this reply answers the request sent with `request_id` / `session_epoch`.
    /// Legacy hosts omit correlation (0) and are accepted; a mismatched id or epoch, or a
    /// provider-signalled stale session, must never be applied (not even its counters).
    pub fn answers(&self, request_id: ControlRequestId, session_epoch: u64) -> bool {
        !((self.request_id != 0 && self.request_id != request_id)
            || (session_epoch != 0
                && self.session_epoch != 0
                && self.session_epoch != session_epoch)
            || self.error_kind == Some(ControlErrorKind::StaleSession))
    }

    pub fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            sampled_at: None,
            request_id: 0,
            session_epoch: 0,
            state: TunnelState::Error,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            error: Some(message.clone()),
            error_kind: Some(classify_control_error(&message)),
            revision: 0,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            partial: false,
            probe_result: None,
        }
    }
}

/// Verified cloud-managed tunnel profile kept in memory / secure storage.
///
/// Intentionally does not print `yaml` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedConfig {
    pub revision: u64,
    pub expires_at: u64,
    pub device_id: String,
    pub yaml: String,
    pub signature: String,
}

impl std::fmt::Debug for VerifiedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedConfig")
            .field("revision", &self.revision)
            .field("expires_at", &self.expires_at)
            .field("device_id", &self.device_id)
            .field("yaml_bytes", &self.yaml.len())
            .finish()
    }
}

/// Aggregate interval report queued and posted to `POST /v1/reports` when opt-in reporting is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficReport {
    pub id: String,
    pub revision: u64,
    pub started_at: u64,
    pub ended_at: u64,
    pub uploaded: u64,
    pub downloaded: u64,
}

/// Optional, privacy-minimal device metadata sent on `POST /v1/login` and the first
/// authenticated `/v1/events` `heartbeat` of each connection/reconnect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
}

impl DeviceInfo {
    /// Strip control characters, trim whitespace, enforce per-field character limits
    /// (`name`/`model` <= 128, others <= 64), and return `None` when no field remains.
    pub fn sanitize(self) -> Option<Self> {
        use crate::device_info::{MAX_DEVICE_FIELD_CHARS, MAX_DEVICE_LABEL_CHARS, sanitize_field};

        let clean = Self {
            name: sanitize_field(self.name.as_deref(), MAX_DEVICE_LABEL_CHARS),
            model: sanitize_field(self.model.as_deref(), MAX_DEVICE_LABEL_CHARS),
            model_id: sanitize_field(self.model_id.as_deref(), MAX_DEVICE_FIELD_CHARS),
            os: sanitize_field(self.os.as_deref(), MAX_DEVICE_FIELD_CHARS),
            os_version: sanitize_field(self.os_version.as_deref(), MAX_DEVICE_FIELD_CHARS),
            arch: sanitize_field(self.arch.as_deref(), MAX_DEVICE_FIELD_CHARS),
            app_version: sanitize_field(self.app_version.as_deref(), MAX_DEVICE_FIELD_CHARS),
        };
        if clean.name.is_none()
            && clean.model.is_none()
            && clean.model_id.is_none()
            && clean.os.is_none()
            && clean.os_version.is_none()
            && clean.arch.is_none()
            && clean.app_version.is_none()
        {
            None
        } else {
            Some(clean)
        }
    }
}

/// Wire request for `POST /v1/login`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginApiRequest {
    pub email: String,
    pub password: String,
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_info: Option<DeviceInfo>,
}

/// Wire response for `POST /v1/login`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginApiResponse {
    pub token: String,
    pub account: String,
}

/// Wire response for `GET /v1/config`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigApiResponse {
    pub revision: u64,
    pub expires_at: i64,
    pub device_id: String,
    pub yaml: String,
    pub signature: String,
}

/// Wire error body returned by the server (`{"error": "..."}`).
#[derive(Debug, Deserialize)]
pub struct ApiErrorBody {
    pub error: Option<String>,
}

/// Unauthenticated service discovery result from `GET /v1/service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredService {
    pub url: String,
    pub key: String,
}

#[cfg(test)]
mod config_failure_tests {
    use super::{ConfigFailure, ConfigStage};
    use crate::api::ApiError;

    fn wire(failure: ConfigFailure) -> serde_json::Value {
        serde_json::to_value(failure).unwrap()
    }

    #[test]
    fn reduces_raw_errors_to_closed_values() {
        let raw = "rule provider ads: Get \"https://user:secret@dns.example/geoip?token=abc\": context deadline exceeded";
        assert_eq!(
            wire(ConfigFailure::classify(ConfigStage::Apply, raw)),
            serde_json::json!({"resource": "ruleProvider", "stage": "apply", "reason": "timeout"})
        );
        assert_eq!(
            wire(ConfigFailure::classify(
                ConfigStage::Apply,
                "password: hunter2"
            )),
            serde_json::json!({"resource": "config", "stage": "apply", "reason": "unknown"})
        );
        assert_eq!(
            wire(ConfigFailure::classify(
                ConfigStage::Verify,
                "Configuration signature verification failed."
            )),
            serde_json::json!({"resource": "config", "stage": "verify", "reason": "signature"})
        );
    }

    /// Engine messages as they reach `HostResponse.error` (see `engine/meow-config`).
    #[test]
    fn engine_download_failures_keep_their_resource_and_reason() {
        for (download, reason) in [
            ("HTTP 502", "server"),
            ("HTTP 401 (status 401, login token rejected)", "server"),
            ("HTTP 504 (resource timed out)", "timeout"),
            ("HTTP 413 (resource too large)", "tooLarge"),
            ("TLS handshake to dingo.example: certificate verify failed", "tls"),
            ("network error: connect to dingo.example:443: Connection refused (os error 61)", "network"),
            ("network error: connect to dingo.example:443 timed out after 15s", "timeout"),
            ("network error: connect to dingo.example:443: Operation not permitted; permission denied", "permission"),
            ("invalid resource URL: unsupported scheme, only https can be proxied; change it or use the direct source", "unsupported"),
        ] {
            for file in ["geoip mmdb Country.mmdb", "ASN mmdb GeoLite2-ASN.mmdb", "geosite database GeoSite.dat"] {
                let raw = format!(
                    "engine reload failed: {file}: Dingo resource proxy download for github.com failed: {download} (missing file)"
                );
                assert_eq!(
                    wire(ConfigFailure::classify(ConfigStage::Apply, &raw)),
                    serde_json::json!({"resource": "geoData", "stage": "apply", "reason": reason}),
                    "{raw}"
                );
            }
        }
    }

    #[test]
    fn engine_tokens_map_to_closed_values() {
        for (resource, reason, expected_resource, expected_reason) in [
            ("asn-mmdb", "file-missing", "geoData", "fileMissing"),
            ("geoip", "timeout", "geoData", "timeout"),
            ("rule-provider", "unsupported", "ruleProvider", "unsupported"),
            ("proxy-provider", "tls", "proxyProvider", "tls"),
            ("proxy-group", "unknown-reference", "config", "invalid"),
            ("unknown", "unknown", "config", "unknown"),
        ] {
            let message = format!(
                "engine start failed: stage=start resource={resource} reason={reason}"
            );
            assert_eq!(
                wire(ConfigFailure::engine_start(&message).unwrap()),
                serde_json::json!({
                    "resource": expected_resource,
                    "stage": "apply",
                    "reason": expected_reason
                }),
                "{message}"
            );
        }
    }

    #[test]
    fn only_engine_rejections_count_as_start_failures() {
        for message in [
            "VPN permission was not granted; the connection was cancelled.",
            "the VPN permission was revoked",
            "VPN tunnel failed to start (check system extension status and configuration).",
            "VPN tunnel closed unexpectedly: broken pipe",
            "Failed to read VPN status: connection timed out",
            "Dingo service is shutting down.",
        ] {
            assert_eq!(ConfigFailure::engine_start(message), None, "{message}");
        }
    }

    #[test]
    fn typed_fetch_errors_keep_their_reason() {
        let http = ApiError::HttpStatus {
            status: 502,
            message: "signature".to_owned(),
        };
        assert_eq!(wire(ConfigFailure::fetch(&http))["reason"], "server");
        let network = ApiError::Network("broken pipe".to_owned());
        assert_eq!(wire(ConfigFailure::fetch(&network))["reason"], "network");
    }
}
