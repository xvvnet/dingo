use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::Digest as _;
use url::{Host, Url};

use crate::storage::PinSource;
use crate::types::{ConfigApiResponse, VerifiedConfig};

/// Canonical signing payload prefix specified by the Dingo wire contract.
pub const SIGNING_PREFIX: &str = "dingo-v1";

/// Maximum accepted YAML payload size (4 MiB) to guard against malformed/oversized responses.
pub const MAX_YAML_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted length in bytes for an operator API base URL.
pub const MAX_API_URL_BYTES: usize = 2048;

/// Runtime or build-time operator configuration (`DINGO_API_URL` and `DINGO_CONFIG_KEY`).
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorConfig {
    /// Normalized API base URL with no trailing slash.
    pub api_url: String,
    /// Raw 32-byte Ed25519 public verifying key for signed cloud configs.
    pub config_key: [u8; 32],
}

impl OperatorConfig {
    /// Deterministic hex fingerprint binding credentials and local state to the exact
    /// `(api_url, config_key)` operator identity.
    pub fn scope_fingerprint(&self) -> String {
        let mut msg = Vec::with_capacity(self.api_url.len() + 1 + 32 + 16);
        msg.extend_from_slice(b"dingo-scope-v1\n");
        msg.extend_from_slice(self.api_url.as_bytes());
        msg.push(b'\n');
        msg.extend_from_slice(&self.config_key);
        let digest = sha256(&msg);
        // 16 bytes (128 bits / 32 hex chars) is collision-resistant and compact for Keychain/filenames.
        let mut out = String::with_capacity(32);
        for b in &digest[..16] {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Encode the raw 32-byte Ed25519 verifying key as canonical standard base64.
    pub fn config_key_b64(&self) -> String {
        STANDARD.encode(self.config_key)
    }
}

/// Standard FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

impl std::fmt::Debug for OperatorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorConfig")
            .field("api_url", &self.api_url)
            .field("config_key_configured", &true)
            .finish()
    }
}

/// Resolution result for operator configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorConfigState {
    Configured(OperatorConfig),
    /// Neither `DINGO_API_URL` nor `DINGO_CONFIG_KEY` was supplied.
    Unconfigured(String),
    /// At least one operator env var was supplied, but the configuration is incomplete or invalid.
    Misconfigured(String),
}

impl OperatorConfigState {
    pub fn is_configured(&self) -> bool {
        matches!(self, Self::Configured(_))
    }

    pub fn as_configured(&self) -> Option<&OperatorConfig> {
        match self {
            Self::Configured(cfg) => Some(cfg),
            Self::Unconfigured(_) | Self::Misconfigured(_) => None,
        }
    }

    pub fn unconfigured_reason(&self) -> Option<&str> {
        match self {
            Self::Configured(_) => None,
            Self::Unconfigured(reason) | Self::Misconfigured(reason) => Some(reason.as_str()),
        }
    }

    pub fn misconfiguration_error(&self) -> Option<&str> {
        match self {
            Self::Misconfigured(reason) => Some(reason.as_str()),
            Self::Configured(_) | Self::Unconfigured(_) => None,
        }
    }
}

/// Decision produced when comparing a newly discovered `(url, public_key)` against an existing
/// pinned server configuration. Enforces explicit first-trust and prevents silent overwrite of
/// existing (especially manual/link) pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinDecision {
    /// Exact `(url, public_key)` is already pinned and trusted.
    AlreadyTrusted,
    /// No pin exists yet for this server URL; user must explicitly confirm trust before sending
    /// credentials.
    RequiresFirstTrust { url: String, public_key: String },
    /// A pin already exists for the same server URL with a DIFFERENT public key. Never overwrite
    /// automatically; require explicit user confirmation of the key change.
    KeyMismatch {
        url: String,
        pinned_key: String,
        pinned_source: PinSource,
        discovered_key: String,
    },
}

/// Evaluate how a discovered `(url, key)` relates to the currently pinned operator configuration.
///
/// Both URLs and keys are validated/canonicalized before comparison so formatting differences
/// (uppercase host, default `:443`, surrounding whitespace) never cause false mismatches.
pub fn evaluate_pin_decision(
    current: Option<(&OperatorConfig, PinSource)>,
    discovered_url: &str,
    discovered_key_b64: &str,
) -> Result<PinDecision, String> {
    let discovered = parse_operator_pair(discovered_url, discovered_key_b64)?;
    let discovered_key = discovered.config_key_b64();
    match current {
        Some((pinned, source)) if pinned.api_url == discovered.api_url => {
            if pinned.config_key == discovered.config_key {
                Ok(PinDecision::AlreadyTrusted)
            } else {
                Ok(PinDecision::KeyMismatch {
                    url: discovered.api_url,
                    pinned_key: pinned.config_key_b64(),
                    pinned_source: source,
                    discovered_key,
                })
            }
        }
        _ => Ok(PinDecision::RequiresFirstTrust {
            url: discovered.api_url,
            public_key: discovered_key,
        }),
    }
}

/// Parse and validate the operator default pair from runtime env vars with compile-time env
/// fallbacks. Runtime and build-time values are resolved strictly as pairs so a partial runtime
/// env setting never silently mixes with a compile-time default.
pub fn resolve_default_operator_config(
    runtime_url: Option<&str>,
    runtime_key: Option<&str>,
    build_url: Option<&str>,
    build_key: Option<&str>,
) -> OperatorConfigState {
    let rt_url = runtime_url.map(str::trim).filter(|s| !s.is_empty());
    let rt_key = runtime_key.map(str::trim).filter(|s| !s.is_empty());
    if rt_url.is_some() || rt_key.is_some() {
        return parse_operator_config(rt_url, rt_key);
    }

    let b_url = build_url.map(str::trim).filter(|s| !s.is_empty());
    let b_key = build_key.map(str::trim).filter(|s| !s.is_empty());
    parse_operator_config(b_url, b_key)
}

/// Parse and validate operator configuration defaults for the current platform.
///
/// - On desktop (`macos`, `windows`, `linux`): runtime `DINGO_API_URL`/`DINGO_CONFIG_KEY` env vars
///   with compile-time `option_env!` pair fallback.
/// - On iOS (`target_os = "ios"`): **never** reads compile-time desktop defaults; reads embedded
///   configuration ONLY from main bundle `Info.plist` keys `DingoServerURL` / `DingoServerKey`
///   (which are populated exclusively when `DINGO_IOS_EMBED_SERVER=true`).
pub fn resolve_operator_config() -> OperatorConfigState {
    #[cfg(target_os = "ios")]
    {
        let plist_url = crate::apple_bundle::main_bundle_info_string("DingoServerURL");
        let plist_key = crate::apple_bundle::main_bundle_info_string("DingoServerKey");
        resolve_default_operator_config(plist_url.as_deref(), plist_key.as_deref(), None, None)
    }

    #[cfg(not(target_os = "ios"))]
    {
        let runtime_url = std::env::var("DINGO_API_URL").ok();
        let runtime_key = std::env::var("DINGO_CONFIG_KEY").ok();
        resolve_default_operator_config(
            runtime_url.as_deref(),
            runtime_key.as_deref(),
            option_env!("DINGO_API_URL"),
            option_env!("DINGO_CONFIG_KEY"),
        )
    }
}

/// Validate a required `(url, public_key)` pair, rejecting empty values, invalid URLs,
/// non-loopback HTTP, credentials/query/fragment/trailing slashes, invalid base64, wrong key
/// lengths, invalid curve points, and weak (small-order) Ed25519 keys.
pub fn parse_operator_pair(api_url: &str, config_key_b64: &str) -> Result<OperatorConfig, String> {
    let normalized_url = validate_api_url(api_url)?;
    let trimmed_key = config_key_b64.trim();
    if trimmed_key.is_empty() {
        return Err("DINGO_CONFIG_KEY cannot be empty.".to_owned());
    }
    let config_key = decode_public_key(trimmed_key)?;
    Ok(OperatorConfig {
        api_url: normalized_url,
        config_key,
    })
}

/// Validate an explicit pair of `DINGO_API_URL` and `DINGO_CONFIG_KEY`.
pub fn parse_operator_config(
    api_url: Option<&str>,
    config_key_b64: Option<&str>,
) -> OperatorConfigState {
    let trimmed_url = api_url.map(str::trim).filter(|s| !s.is_empty());
    let trimmed_key = config_key_b64.map(str::trim).filter(|s| !s.is_empty());

    let (raw_url, raw_key) = match (trimmed_url, trimmed_key) {
        (None, None) => {
            return OperatorConfigState::Unconfigured(
                "Operator service is not configured (missing DINGO_API_URL and DINGO_CONFIG_KEY)."
                    .to_owned(),
            );
        }
        (None, Some(_)) => {
            return OperatorConfigState::Misconfigured(
                "Operator endpoint is missing (DINGO_API_URL is unset while DINGO_CONFIG_KEY is set)."
                    .to_owned(),
            );
        }
        (Some(_), None) => {
            return OperatorConfigState::Misconfigured(
                "Operator signing key is missing (DINGO_CONFIG_KEY is unset while DINGO_API_URL is set)."
                    .to_owned(),
            );
        }
        (Some(u), Some(k)) => (u, k),
    };

    let normalized_url = match validate_api_url(raw_url) {
        Ok(u) => u,
        Err(reason) => return OperatorConfigState::Misconfigured(reason),
    };

    let key_bytes = match decode_public_key(raw_key) {
        Ok(k) => k,
        Err(reason) => return OperatorConfigState::Misconfigured(reason),
    };

    OperatorConfigState::Configured(OperatorConfig {
        api_url: normalized_url,
        config_key: key_bytes,
    })
}

/// Normalize a user-supplied server URL for unauthenticated service discovery (`GET /v1/service`).
///
/// Accepts optional trailing slash(es) on the path (stripping them before running the full
/// `validate_api_url` checks), while strictly enforcing HTTPS (or loopback HTTP), no credentials,
/// no query parameters or fragments, no control characters, and max length bounds.
pub fn normalize_discovery_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DINGO_API_URL cannot be empty.".to_owned());
    }
    if trimmed.len() > MAX_API_URL_BYTES {
        return Err("DINGO_API_URL exceeds the maximum allowed length.".to_owned());
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err("DINGO_API_URL must not contain control characters.".to_owned());
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("DINGO_API_URL must not contain query parameters or fragments.".to_owned());
    }
    let without_trailing = match trimmed.split_once("://") {
        Some((scheme, rest)) => {
            let clean_rest = rest.trim_end_matches('/');
            if clean_rest.is_empty() {
                return Err("DINGO_API_URL must specify a host.".to_owned());
            }
            format!("{scheme}://{clean_rest}")
        }
        None => trimmed.to_owned(),
    };
    validate_api_url(&without_trailing)
}

/// Validate `DINGO_API_URL`: must be `https://`, except `http://` is permitted for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`), with no embedded credentials, query string, or fragment.
/// Returns the normalized URL without trailing slash.
pub fn validate_api_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DINGO_API_URL cannot be empty.".to_owned());
    }
    if trimmed.len() > MAX_API_URL_BYTES {
        return Err("DINGO_API_URL exceeds the maximum allowed length.".to_owned());
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err("DINGO_API_URL must not contain control characters.".to_owned());
    }
    if trimmed.ends_with('/') {
        return Err("DINGO_API_URL must not end with a trailing slash.".to_owned());
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err("DINGO_API_URL must not contain credentials.".to_owned());
        }
    }

    let parsed =
        Url::parse(trimmed).map_err(|e| format!("DINGO_API_URL is not a valid URL: {e}"))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("DINGO_API_URL must not contain credentials.".to_owned());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("DINGO_API_URL must not contain query parameters or fragments.".to_owned());
    }

    let host = parsed
        .host()
        .ok_or_else(|| "DINGO_API_URL must specify a host.".to_owned())?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_host(&host) {
                return Err(
                    "DINGO_API_URL must use HTTPS (plain HTTP is only allowed for loopback addresses)."
                        .to_owned(),
                );
            }
        }
        other => {
            return Err(format!(
                "DINGO_API_URL scheme '{other}' is unsupported; use https."
            ));
        }
    }

    // Preserve exact origin + optional path prefix, ensuring no trailing slash.
    let mut normalized = parsed.to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Decode standard base64 Ed25519 public key (raw 32 bytes) and verify it is a valid,
/// non-weak (not small-order) Ed25519 point.
pub fn decode_public_key(b64: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD
        .decode(b64.trim())
        .map_err(|_| "DINGO_CONFIG_KEY is not valid standard base64.".to_owned())?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "DINGO_CONFIG_KEY must decode to exactly 32 raw bytes.".to_owned())?;
    let key = VerifyingKey::from_bytes(&array)
        .map_err(|_| "DINGO_CONFIG_KEY is not a valid Ed25519 public key.".to_owned())?;
    if key.is_weak() {
        return Err("DINGO_CONFIG_KEY must not be a weak Ed25519 public key.".to_owned());
    }
    Ok(array)
}

/// Build the exact canonical signing payload:
/// `"dingo-v1\n{deviceId}\n{revision}\n{expiresAt}\n{yaml}"`
/// with actual LF separators and verbatim `yaml`, no extra trailing newline.
pub fn build_signing_message(
    device_id: &str,
    revision: u64,
    expires_at: u64,
    yaml: &str,
) -> String {
    format!("{SIGNING_PREFIX}\n{device_id}\n{revision}\n{expires_at}\n{yaml}")
}

/// Verify an Ed25519 signature over the canonical config payload using strict verification.
pub fn verify_config_signature(
    public_key: &[u8; 32],
    device_id: &str,
    revision: u64,
    expires_at: u64,
    yaml: &str,
    signature_b64: &str,
) -> Result<(), String> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|_| "Configured Ed25519 public key is invalid.".to_owned())?;
    if verifying_key.is_weak() {
        return Err("Configured Ed25519 public key is weak and cannot be trusted.".to_owned());
    }
    let sig_bytes = STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| "Configuration signature is not valid standard base64.".to_owned())?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Configuration signature must decode to 64 bytes.".to_owned())?;
    let signature = Signature::from_bytes(&sig_array);

    let message = build_signing_message(device_id, revision, expires_at, yaml);
    verifying_key
        .verify_strict(message.as_bytes(), &signature)
        .map_err(|_| "Configuration signature verification failed.".to_owned())
}

/// Validate a freshly received `ConfigApiResponse` against the pinned operator key,
/// local device ID, current wall clock, and anti-rollback revision floor.
pub fn validate_config_response(
    response: ConfigApiResponse,
    public_key: &[u8; 32],
    expected_device_id: &str,
    now_secs: u64,
    min_revision: u64,
) -> Result<VerifiedConfig, String> {
    if response.revision == 0 {
        return Err("Configuration revision must be a positive integer.".to_owned());
    }
    if response.revision < min_revision {
        return Err(format!(
            "Configuration revision {} is older than the last accepted revision {}.",
            response.revision, min_revision
        ));
    }
    if response.expires_at <= 0 {
        return Err("Configuration expiration timestamp is invalid.".to_owned());
    }
    let expires_at = response.expires_at as u64;
    if expires_at <= now_secs {
        return Err("Configuration has already expired.".to_owned());
    }
    if response.device_id != expected_device_id {
        return Err("Configuration is bound to a different device.".to_owned());
    }
    if response.yaml.trim().is_empty() {
        return Err("Configuration payload is empty.".to_owned());
    }
    if response.yaml.len() > MAX_YAML_BYTES {
        return Err("Configuration payload exceeds the maximum allowed size.".to_owned());
    }

    verify_config_signature(
        public_key,
        &response.device_id,
        response.revision,
        expires_at,
        &response.yaml,
        &response.signature,
    )?;

    Ok(VerifiedConfig {
        revision: response.revision,
        expires_at,
        device_id: response.device_id,
        yaml: response.yaml,
        signature: response.signature,
    })
}

/// Re-verify a cached `VerifiedConfig` loaded from storage before trusting or applying it.
///
/// Enforces positive revision, anti-rollback floor (`min_revision`), device binding,
/// non-expiration, payload size bounds, and strict Ed25519 signature verification.
pub fn revalidate_cached_config(
    cached: &VerifiedConfig,
    public_key: &[u8; 32],
    expected_device_id: &str,
    now_secs: u64,
    min_revision: u64,
) -> Result<(), String> {
    if cached.revision == 0 {
        return Err("Cached configuration revision is invalid.".to_owned());
    }
    if cached.revision < min_revision {
        return Err(format!(
            "Cached configuration revision {} is older than the last accepted revision {}.",
            cached.revision, min_revision
        ));
    }
    if cached.device_id != expected_device_id {
        return Err("Cached configuration does not match this device.".to_owned());
    }
    if cached.expires_at <= now_secs {
        return Err("Cached configuration has expired.".to_owned());
    }
    if cached.yaml.trim().is_empty() || cached.yaml.len() > MAX_YAML_BYTES {
        return Err("Cached configuration payload is invalid.".to_owned());
    }

    verify_config_signature(
        public_key,
        &cached.device_id,
        cached.revision,
        cached.expires_at,
        &cached.yaml,
        &cached.signature,
    )
}
