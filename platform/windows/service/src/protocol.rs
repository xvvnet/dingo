//! Shared IPC wire protocol (`HostRequest` / `HostResponse`) and length-prefixed framing.
//!
//! Matches `ext/dingo-native/src/types.rs` exactly without depending on the GUI crate.
//! All framing is `u32` little-endian length prefix + UTF-8 JSON payload, strictly bounded
//! to `MAX_FRAME_BYTES` (4 MiB) in both directions.

use std::fmt;
use std::io::{Read, Write};

use dingo_engine::probe::{ProbeRequest, ProbeResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Local Windows named pipe endpoint for the Dingo host service.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_NAME: &str = r"\\.\pipe\Dingo.Host.v1";

/// Maximum permitted length of a single IPC JSON frame (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted YAML configuration size in bytes (bounded within the 4 MiB frame cap).
pub const MAX_YAML_BYTES: usize = MAX_FRAME_BYTES;

/// Hard upper bound on diagnostic connection objects forwarded in a single status response.
pub const MAX_DIAGNOSTIC_CONNECTIONS: usize = 64;

/// Hard upper bound on flow row objects forwarded in a single status response.
pub const MAX_FLOW_ROWS: usize = 256;

/// Tunnel lifecycle state matching `ext/dingo-native/src/types.rs::TunnelState`.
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

/// Where the engine downloads rule sets and geodata from. Kept in memory only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceSource {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl fmt::Debug for ResourceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceSource")
            .field("source", &self.source)
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

impl Drop for ResourceSource {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Wire request matching `ext/dingo-native/src/types.rs::HostRequest`.
///
/// Intentionally omits `yaml` from `Debug` output so configuration secrets are never logged.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostRequest {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_source: Option<ResourceSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeRequest>,
}

impl fmt::Debug for HostRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRequest")
            .field("action", &self.action)
            .field("yaml_bytes", &self.yaml.as_ref().map(String::len))
            .field("revision", &self.revision)
            .field("diagnostics", &self.diagnostics)
            .field("expires_at", &self.expires_at)
            .field("resource_source", &self.resource_source)
            .field("probe", &self.probe.as_ref().map(|probe| probe.kind))
            .finish()
    }
}

/// Wire response matching `ext/dingo-native/src/types.rs::HostResponse`.
///
/// Uses `serde_json::Value` for `connections` and `flows` so the Windows service has zero
/// dependency on `dingo-native`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled_at: Option<u64>,
    pub state: TunnelState,
    #[serde(default)]
    pub uploaded: u64,
    #[serde(default)]
    pub downloaded: u64,
    /// UTC Unix epoch milliseconds when the active tunnel session connected.
    #[serde(default)]
    pub connected_at: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub connections: Vec<serde_json::Value>,
    #[serde(default)]
    pub active_tcp: u64,
    #[serde(default)]
    pub flows: Vec<serde_json::Value>,
    #[serde(default)]
    pub partial: bool,
    /// Only on replies to `probe`; one that did not run sets `error` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_result: Option<ProbeResult>,
}

impl Default for HostResponse {
    fn default() -> Self {
        Self::disconnected()
    }
}

impl HostResponse {
    pub fn disconnected() -> Self {
        Self {
            state: TunnelState::Disconnected,
            sampled_at: None,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            error: None,
            revision: 0,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            partial: false,
            probe_result: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            state: TunnelState::Error,
            sampled_at: None,
            uploaded: 0,
            downloaded: 0,
            connected_at: None,
            error: Some(message.into()),
            revision: 0,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            partial: false,
            probe_result: None,
        }
    }
}

/// Strictly validated request produced from a raw UTF-8 JSON payload.
pub enum ValidatedRequest {
    Traffic,
    Probe(ProbeRequest),
    Status {
        diagnostics: bool,
        revision: Option<u64>,
        expires_at: Option<u64>,
        resource_source: Option<ResourceSource>,
    },
    Connect {
        yaml: Zeroizing<String>,
        revision: u64,
        diagnostics: bool,
        expires_at: Option<u64>,
        resource_source: Option<ResourceSource>,
    },
    Reload {
        yaml: Zeroizing<String>,
        revision: u64,
        diagnostics: bool,
        expires_at: Option<u64>,
        resource_source: Option<ResourceSource>,
    },
    Disconnect,
}

impl fmt::Debug for ValidatedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status {
                diagnostics,
                revision,
                expires_at,
                resource_source,
            } => f
                .debug_struct("Status")
                .field("diagnostics", diagnostics)
                .field("revision", revision)
                .field("expires_at", expires_at)
                .field("resource_source", resource_source)
                .finish(),
            Self::Connect {
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source,
            } => f
                .debug_struct("Connect")
                .field("yaml_bytes", &yaml.len())
                .field("revision", revision)
                .field("diagnostics", diagnostics)
                .field("expires_at", expires_at)
                .field("resource_source", resource_source)
                .finish(),
            Self::Reload {
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source,
            } => f
                .debug_struct("Reload")
                .field("yaml_bytes", &yaml.len())
                .field("revision", revision)
                .field("diagnostics", diagnostics)
                .field("expires_at", expires_at)
                .field("resource_source", resource_source)
                .finish(),
            Self::Traffic => write!(f, "Traffic"),
            Self::Probe(probe) => write!(f, "Probe({:?})", probe.kind),
            Self::Disconnect => write!(f, "Disconnect"),
        }
    }
}

/// Validate a 4-byte little-endian length prefix.
pub fn decode_frame_len(header: [u8; 4]) -> Result<usize, String> {
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 {
        return Err("Empty request JSON".to_owned());
    }
    if len > MAX_FRAME_BYTES {
        return Err(format!(
            "IPC frame length {len} exceeds maximum allowed size ({MAX_FRAME_BYTES} bytes)"
        ));
    }
    Ok(len)
}

/// Encode a payload with a 4-byte little-endian length prefix.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.is_empty() {
        return Err("Cannot encode empty IPC frame".to_owned());
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "IPC response length {} exceeds maximum allowed size ({MAX_FRAME_BYTES} bytes)",
            payload.len()
        ));
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// Read one length-prefixed frame from a synchronous reader (used in tests and self-test).
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("Failed to read IPC frame header: {e}"))?;
    let len = decode_frame_len(header)?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("Failed to read IPC frame payload: {e}"))?;
    Ok(buf)
}

/// Write one length-prefixed frame to a synchronous writer (used in tests and self-test).
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    let framed = encode_frame(payload)?;
    writer
        .write_all(&framed)
        .map_err(|e| format!("Failed to write IPC frame: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("Failed to flush IPC frame: {e}"))
}

/// Serialize a `HostResponse` to UTF-8 JSON guaranteed to fit within `MAX_FRAME_BYTES`.
pub fn encode_response_json(resp: &HostResponse) -> Vec<u8> {
    const FALLBACK: &[u8] = br#"{"state":"error","uploaded":0,"downloaded":0,"connectedAt":null,"error":"JSON serialization failed","revision":0,"connections":[],"activeTcp":0,"flows":[],"partial":false}"#;

    if let Ok(bytes) = serde_json::to_vec(resp)
        && !bytes.is_empty()
        && bytes.len() <= MAX_FRAME_BYTES
    {
        return bytes;
    }

    // If telemetry arrays somehow pushed the payload over 4 MiB, degrade gracefully
    // by omitting `connections` / `flows` and marking `partial = true`.
    let mut trimmed = resp.clone();
    trimmed.connections.clear();
    trimmed.flows.clear();
    trimmed.partial = true;
    if let Ok(bytes) = serde_json::to_vec(&trimmed)
        && !bytes.is_empty()
        && bytes.len() <= MAX_FRAME_BYTES
    {
        return bytes;
    }

    FALLBACK.to_vec()
}

/// Strictly parse and validate a raw UTF-8 JSON `HostRequest` payload.
///
/// Rejects unknown fields, arbitrary paths/commands, invalid integer/boolean types,
/// NUL bytes, empty/oversized YAML, non-positive revisions on connect/reload, and
/// non-positive `expiresAt` values.
pub fn parse_and_validate_request(raw: &[u8]) -> Result<ValidatedRequest, String> {
    if raw.is_empty() {
        return Err("Empty request JSON".to_owned());
    }
    if raw.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "Request size exceeds maximum allowed frame ({MAX_FRAME_BYTES} bytes)"
        ));
    }

    let text = std::str::from_utf8(raw).map_err(|_| "Request is not valid UTF-8".to_owned())?;
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("Invalid request JSON: {e}"))?;
    let Some(map) = value.as_object() else {
        return Err("Invalid request JSON: Request must be a JSON object".to_owned());
    };

    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "action" | "yaml" | "revision" | "diagnostics" | "expiresAt" | "resourceSource" | "probe"
        ) {
            return Err("Unexpected field in host request".to_owned());
        }
    }

    let Some(action) = map
        .get("action")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err("Missing or invalid 'action' field".to_owned());
    };

    if action == "probe" {
        return match map.get("probe") {
            Some(probe) if map.len() == 2 => ProbeRequest::parse(probe.to_string().as_bytes())
                .map(ValidatedRequest::Probe)
                .map_err(str::to_owned),
            _ => Err("failed".to_owned()),
        };
    }
    reject_unexpected_field(map, "probe", action)?;

    match action {
        "status" => {
            reject_unexpected_field(map, "yaml", "status")?;
            let diagnostics = parse_optional_bool(map.get("diagnostics"), "status")?;
            let revision = parse_optional_non_negative_u64(map.get("revision"), "status")?;
            let expires_at = parse_optional_positive_u64(map.get("expiresAt"), "status")?;
            Ok(ValidatedRequest::Status {
                diagnostics,
                revision: revision.filter(|&r| r > 0),
                expires_at,
                resource_source: parse_resource_source(map.get("resourceSource"))?,
            })
        }
        "traffic" if map.len() == 1 => Ok(ValidatedRequest::Traffic),
        "disconnect" => {
            reject_unexpected_field(map, "yaml", "disconnect")?;
            reject_unexpected_field(map, "revision", "disconnect")?;
            reject_unexpected_field(map, "diagnostics", "disconnect")?;
            reject_unexpected_field(map, "expiresAt", "disconnect")?;
            reject_unexpected_field(map, "resourceSource", "disconnect")?;
            Ok(ValidatedRequest::Disconnect)
        }
        "connect" | "reload" => {
            let yaml = parse_required_yaml(map.get("yaml"), action)?;
            let revision = parse_required_positive_u64(map.get("revision"), action)?;
            let diagnostics = parse_optional_bool(map.get("diagnostics"), action)?;
            let expires_at = parse_optional_positive_u64(map.get("expiresAt"), action)?;
            let resource_source = parse_resource_source(map.get("resourceSource"))?;
            if action == "connect" {
                Ok(ValidatedRequest::Connect {
                    yaml,
                    revision,
                    diagnostics,
                    expires_at,
                    resource_source,
                })
            } else {
                Ok(ValidatedRequest::Reload {
                    yaml,
                    revision,
                    diagnostics,
                    expires_at,
                    resource_source,
                })
            }
        }
        other => {
            let safe_action: String = other
                .chars()
                .filter(|c| !c.is_control())
                .take(32)
                .collect();
            Err(format!("Unknown action '{safe_action}'"))
        }
    }
}

/// The engine checks the values. The error never echoes them.
fn parse_resource_source(
    val: Option<&serde_json::Value>,
) -> Result<Option<ResourceSource>, String> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => ResourceSource::deserialize(value)
            .map(Some)
            .map_err(|_| "Invalid 'resourceSource' field".to_owned()),
    }
}

fn reject_unexpected_field(
    map: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    action: &str,
) -> Result<(), String> {
    if let Some(val) = map.get(field)
        && !val.is_null()
    {
        return Err(format!("'{action}' does not accept field '{field}'"));
    }
    Ok(())
}

fn parse_optional_bool(val: Option<&serde_json::Value>, action: &str) -> Result<bool, String> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("'{action}' field 'diagnostics' must be a boolean")),
    }
}

fn parse_optional_non_negative_u64(
    val: Option<&serde_json::Value>,
    action: &str,
) -> Result<Option<u64>, String> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("'{action}' field 'revision' must be a non-negative integer")),
    }
}

fn parse_required_positive_u64(
    val: Option<&serde_json::Value>,
    action: &str,
) -> Result<u64, String> {
    match val.and_then(serde_json::Value::as_u64) {
        Some(n) if n > 0 => Ok(n),
        _ => Err(format!(
            "'{action}' requires a positive integer 'revision' field"
        )),
    }
}

fn parse_optional_positive_u64(
    val: Option<&serde_json::Value>,
    action: &str,
) -> Result<Option<u64>, String> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n > 0 => Ok(Some(n)),
            _ => Err(format!(
                "'{action}' field 'expiresAt' must be a positive integer"
            )),
        },
    }
}

fn parse_required_yaml(
    val: Option<&serde_json::Value>,
    action: &str,
) -> Result<Zeroizing<String>, String> {
    let Some(raw) = val.and_then(serde_json::Value::as_str) else {
        return Err(format!(
            "'{action}' requires a non-empty string 'yaml' field"
        ));
    };
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(format!(
            "'{action}' requires a non-empty string 'yaml' field"
        ));
    }
    if raw.len() > MAX_YAML_BYTES {
        return Err("Configuration YAML size is invalid".to_owned());
    }
    if raw.contains('\0') {
        return Err("Configuration YAML contains an unexpected NUL byte".to_owned());
    }
    Ok(Zeroizing::new(raw.to_owned()))
}

/// Extract sanitized telemetry fields from `dingo_engine::Engine::status`'s JSON object.
pub struct EngineTelemetry {
    pub uploaded: u64,
    pub downloaded: u64,
    pub connections: Vec<serde_json::Value>,
    pub flows: Vec<serde_json::Value>,
    pub active_tcp: u64,
    pub partial: bool,
}

impl EngineTelemetry {
    pub fn from_engine_value(value: serde_json::Value, diagnostics_enabled: bool) -> Self {
        let Some(mut obj) = value.as_object().cloned() else {
            return Self {
                uploaded: 0,
                downloaded: 0,
                connections: Vec::new(),
                flows: Vec::new(),
                active_tcp: 0,
                partial: true,
            };
        };

        let uploaded = obj
            .get("uploaded")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let downloaded = obj
            .get("downloaded")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let active_tcp = obj
            .get("activeTcp")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let mut partial = obj
            .get("partial")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let connections = if diagnostics_enabled {
            match obj.remove("connections") {
                Some(serde_json::Value::Array(items)) => items
                    .into_iter()
                    .filter(serde_json::Value::is_object)
                    .take(MAX_DIAGNOSTIC_CONNECTIONS)
                    .collect(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let flows = match obj.remove("flows") {
            Some(serde_json::Value::Array(items)) => {
                if items.len() > MAX_FLOW_ROWS {
                    partial = true;
                }
                items
                    .into_iter()
                    .filter(serde_json::Value::is_object)
                    .take(MAX_FLOW_ROWS)
                    .collect()
            }
            _ => Vec::new(),
        };

        Self {
            uploaded,
            downloaded,
            connections,
            flows,
            active_tcp,
            partial,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_round_trip_and_bounds() {
        let payload = br#"{"action":"status","diagnostics":false}"#;
        let mut wire = Vec::new();
        write_frame(&mut wire, payload).expect("encode frame");
        let mut cursor = Cursor::new(wire);
        let decoded = read_frame(&mut cursor).expect("decode frame");
        assert_eq!(decoded, payload);

        assert!(decode_frame_len(0u32.to_le_bytes()).is_err());
        assert!(decode_frame_len(((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()).is_err());
        assert_eq!(
            decode_frame_len((MAX_FRAME_BYTES as u32).to_le_bytes()).unwrap(),
            MAX_FRAME_BYTES
        );
    }

    #[test]
    fn probe_requests_carry_only_a_probe() {
        let parse = |raw: &str| parse_and_validate_request(raw.as_bytes());
        let probe = r#"{"id":"a","revision":3,"kind":"node","node":"HK 1"}"#;
        assert!(matches!(
            parse(&format!(r#"{{"action":"probe","probe":{probe}}}"#)),
            Ok(ValidatedRequest::Probe(request)) if request.node.as_deref() == Some("HK 1")
        ));
        assert!(parse(r#"{"action":"probe"}"#).is_err());
        assert!(parse(&format!(r#"{{"action":"probe","revision":3,"probe":{probe}}}"#)).is_err());
        assert!(parse(&format!(r#"{{"action":"status","probe":{probe}}}"#)).is_err());
        let addressed = r#"{"id":"a","revision":3,"kind":"dns","url":"https://example.com"}"#;
        assert!(parse(&format!(r#"{{"action":"probe","probe":{addressed}}}"#)).is_err());
    }

    #[test]
    fn host_request_debug_redacts_yaml() {
        let req = HostRequest {
            action: "connect".to_owned(),
            yaml: Some("secret-password: super-sensitive-token".to_owned()),
            revision: Some(3),
            diagnostics: Some(true),
            expires_at: Some(2_000_000_000),
            resource_source: Some(ResourceSource {
                source: "dingo".to_owned(),
                server_url: Some("https://dingo.example".to_owned()),
                token: Some("super-sensitive-token".to_owned()),
            }),
            probe: None,
        };
        let raw = serde_json::to_vec(&req).unwrap();
        let validated = parse_and_validate_request(&raw).unwrap();
        assert!(!format!("{validated:?}").contains("super-sensitive-token"));
        let bad = br#"{"action":"status","resourceSource":{"source":"dingo","tok":"super-sensitive-token"}}"#;
        assert_eq!(
            parse_and_validate_request(bad).unwrap_err(),
            "Invalid 'resourceSource' field"
        );
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("super-sensitive-token"));
        assert!(rendered.contains("yaml_bytes"));
    }

    #[test]
    fn validation_rejects_bad_inputs_and_unknown_fields() {
        assert_eq!(
            parse_and_validate_request(b"").unwrap_err(),
            "Empty request JSON"
        );
        assert_eq!(
            parse_and_validate_request(&[0xff, 0xfe]).unwrap_err(),
            "Request is not valid UTF-8"
        );
        assert!(
            parse_and_validate_request(br#"{"action":"status","extraPath":"C:\\evil"}"#)
                .unwrap_err()
                .contains("Unexpected field")
        );
        assert_eq!(
            parse_and_validate_request(br#"{"action":"connect","yaml":"","revision":1}"#)
                .unwrap_err(),
            "'connect' requires a non-empty string 'yaml' field"
        );
        assert_eq!(
            parse_and_validate_request(br#"{"action":"connect","yaml":"ok","revision":0}"#)
                .unwrap_err(),
            "'connect' requires a positive integer 'revision' field"
        );
        assert_eq!(
            parse_and_validate_request(
                br#"{"action":"connect","yaml":"ok","revision":1,"expiresAt":0}"#
            )
            .unwrap_err(),
            "'connect' field 'expiresAt' must be a positive integer"
        );
        assert_eq!(
            parse_and_validate_request(br#"{"action":"status","diagnostics":"yes"}"#).unwrap_err(),
            "'status' field 'diagnostics' must be a boolean"
        );
        assert!(
            parse_and_validate_request(br#"{"action":"exec"}"#)
                .unwrap_err()
                .contains("Unknown action")
        );
    }

    #[test]
    fn telemetry_omits_connections_when_diagnostics_disabled() {
        let raw = serde_json::json!({
            "uploaded": 123,
            "downloaded": 456,
            "activeTcp": 2,
            "partial": false,
            "connections": [{"id": "1", "domain": "example.com"}],
            "flows": [{"id": "2", "domain": "example.com"}]
        });
        let off = EngineTelemetry::from_engine_value(raw.clone(), false);
        assert_eq!(off.uploaded, 123);
        assert_eq!(off.downloaded, 456);
        assert_eq!(off.active_tcp, 2);
        assert!(off.connections.is_empty());
        assert_eq!(off.flows.len(), 1);

        let on = EngineTelemetry::from_engine_value(raw, true);
        assert_eq!(on.connections.len(), 1);
    }
}
