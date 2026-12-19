use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};

use crate::config::{decode_public_key, normalize_discovery_url};
use crate::types::{
    ApiErrorBody, ConfigApiResponse, DeviceInfo, DiagnosticConnection, DiagnosticsApiRequest,
    DiscoveredService, LoginApiRequest, LoginApiResponse, TrafficReport,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE_BODY_BYTES: u64 = 5 * 1024 * 1024;
const MAX_DISCOVERY_BODY_BYTES: u64 = 16 * 1024;

/// Errors returned by the control-plane HTTP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// HTTP 401: invalid credentials on login, or revoked/expired device bearer token.
    Unauthorized(String),
    /// Non-2xx HTTP response other than 401.
    HttpStatus { status: u16, message: String },
    /// Transport, DNS, TLS, timeout, or connection error.
    Network(String),
    /// Malformed or unexpected JSON body.
    Protocol(String),
}

impl ApiError {
    pub fn user_message(&self) -> String {
        match self {
            Self::Unauthorized(msg) => msg.clone(),
            Self::HttpStatus { status, message } => {
                if message.is_empty() {
                    format!("Server rejected request (HTTP {status}).")
                } else {
                    format!("{message} (HTTP {status})")
                }
            }
            Self::Network(msg) => msg.clone(),
            Self::Protocol(msg) => msg.clone(),
        }
    }
}

/// Abstract control-plane client for production (`UreqApiClient`) and deterministic tests.
pub trait ControlApi: Send + Sync {
    fn login(
        &self,
        api_url: &str,
        email: &str,
        password: &str,
        device_id: &str,
    ) -> Result<LoginApiResponse, ApiError>;

    fn get_config(&self, api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError>;

    fn post_report(
        &self,
        api_url: &str,
        token: &str,
        report: &TrafficReport,
    ) -> Result<(), ApiError>;

    fn post_diagnostics(
        &self,
        api_url: &str,
        token: &str,
        connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError>;

    fn logout(&self, api_url: &str, token: &str) -> Result<(), ApiError>;
}

/// Abstract unauthenticated pre-trust service discovery client (`GET /v1/service`).
///
/// Always operates without bearer tokens, passwords, or cookies so no credentials are ever sent
/// prior to explicit user trust confirmation.
pub trait ServiceDiscovery: Send + Sync {
    fn discover_service(&self, raw_url: &str) -> Result<DiscoveredService, ApiError>;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceApiResponse {
    public_key: String,
}

/// Real HTTPS/loopback-HTTP control-plane client backed by `ureq` + `rustls-platform-verifier`.
///
/// Explicitly disables redirects and proxy leakage for security, enforces timeouts, and never logs
/// bearer tokens, passwords, or YAML bodies.
pub struct UreqApiClient {
    agent: Agent,
    /// Optional `deviceInfo` override for deterministic tests; production uses `None` and reads
    /// the lazily cached runtime `crate::device_info::current()`.
    device_info_override: Option<Option<DeviceInfo>>,
}

impl UreqApiClient {
    pub fn new() -> Self {
        Self::new_inner(None, RootCerts::PlatformVerifier, CONNECT_TIMEOUT, REQUEST_TIMEOUT)
    }

    /// Construct a client with an explicit `deviceInfo` payload (sanitized) for automated tests.
    pub fn with_device_info(device_info: Option<DeviceInfo>) -> Self {
        Self::new_inner(
            Some(device_info.and_then(DeviceInfo::sanitize)),
            RootCerts::PlatformVerifier,
            CONNECT_TIMEOUT,
            REQUEST_TIMEOUT,
        )
    }

    /// Construct a client with custom bounded timeouts (e.g. short shutdown flush inside iOS
    /// Packet Tunnel Extension).
    pub fn with_timeouts(connect_timeout: Duration, request_timeout: Duration) -> Self {
        Self::new_inner(
            None,
            RootCerts::PlatformVerifier,
            connect_timeout,
            request_timeout,
        )
    }

    /// Construct a client trusting explicit root certificates (for local HTTPS integration tests).
    pub fn with_root_certs(root_certs: RootCerts) -> Self {
        Self::new_inner(None, root_certs, CONNECT_TIMEOUT, REQUEST_TIMEOUT)
    }

    fn new_inner(
        device_info_override: Option<Option<DeviceInfo>>,
        root_certs: RootCerts,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        let tls = TlsConfig::builder().root_certs(root_certs).build();

        let config = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(connect_timeout))
            .timeout_global(Some(request_timeout))
            .user_agent(crate::user_agent())
            .build();

        Self {
            agent: Agent::new_with_config(config),
            device_info_override,
        }
    }

    fn resolve_device_info(&self) -> Option<DeviceInfo> {
        match &self.device_info_override {
            Some(override_info) => override_info.clone(),
            None => crate::device_info::current().cloned(),
        }
    }

    fn endpoint(api_url: &str, path: &str) -> String {
        format!("{}{}", api_url.trim_end_matches('/'), path)
    }

    fn extract_error_message(body: &str, status: u16) -> String {
        if let Ok(parsed) = serde_json::from_str::<ApiErrorBody>(body)
            && let Some(msg) = parsed.error
            && !msg.trim().is_empty()
        {
            return msg.trim().to_owned();
        }
        match status {
            401 => "Unauthorized".to_owned(),
            404 => "Profile or endpoint not found.".to_owned(),
            _ => format!("Server error (HTTP {status})."),
        }
    }

    fn read_body_limited(
        mut response: ureq::http::Response<ureq::Body>,
        limit: u64,
    ) -> Result<(u16, String), ApiError> {
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_string()
            .map_err(|e| ApiError::Network(format!("Failed to read server response: {e}")))?;
        Ok((status, body))
    }

    fn read_body(response: ureq::http::Response<ureq::Body>) -> Result<(u16, String), ApiError> {
        Self::read_body_limited(response, MAX_RESPONSE_BODY_BYTES)
    }

    fn handle_json_response<T: DeserializeOwned>(
        response: ureq::http::Response<ureq::Body>,
    ) -> Result<T, ApiError> {
        let (status, body) = Self::read_body(response)?;
        if (200..300).contains(&status) {
            serde_json::from_str(&body)
                .map_err(|e| ApiError::Protocol(format!("Invalid JSON response from server: {e}")))
        } else if status == 401 {
            Err(ApiError::Unauthorized(Self::extract_error_message(
                &body, status,
            )))
        } else {
            Err(ApiError::HttpStatus {
                status,
                message: Self::extract_error_message(&body, status),
            })
        }
    }

    fn handle_empty_or_ok_response(
        response: ureq::http::Response<ureq::Body>,
    ) -> Result<(), ApiError> {
        let (status, body) = Self::read_body(response)?;
        if (200..300).contains(&status) {
            Ok(())
        } else if status == 401 {
            Err(ApiError::Unauthorized(Self::extract_error_message(
                &body, status,
            )))
        } else {
            Err(ApiError::HttpStatus {
                status,
                message: Self::extract_error_message(&body, status),
            })
        }
    }

    fn map_transport_err(err: ureq::Error) -> ApiError {
        ApiError::Network(format!("Unable to reach Dingo server: {err}"))
    }
}

impl Default for UreqApiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceDiscovery for UreqApiClient {
    fn discover_service(&self, raw_url: &str) -> Result<DiscoveredService, ApiError> {
        let normalized_url = normalize_discovery_url(raw_url).map_err(ApiError::Protocol)?;
        let url = Self::endpoint(&normalized_url, "/v1/service");
        let resp = self
            .agent
            .get(&url)
            .header("Accept", "application/json")
            .call()
            .map_err(Self::map_transport_err)?;
        let (status, body) = Self::read_body_limited(resp, MAX_DISCOVERY_BODY_BYTES)?;
        if (300..400).contains(&status) {
            return Err(ApiError::Protocol(
                "Service discovery endpoint returned an unexpected redirect.".to_owned(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(ApiError::HttpStatus {
                status,
                message: Self::extract_error_message(&body, status),
            });
        }
        let parsed: ServiceApiResponse = serde_json::from_str(&body).map_err(|e| {
            ApiError::Protocol(format!("Invalid service discovery response from server: {e}"))
        })?;
        let key_bytes = decode_public_key(&parsed.public_key).map_err(ApiError::Protocol)?;
        Ok(DiscoveredService {
            url: normalized_url,
            key: STANDARD.encode(key_bytes),
        })
    }
}

impl ControlApi for UreqApiClient {
    fn login(
        &self,
        api_url: &str,
        email: &str,
        password: &str,
        device_id: &str,
    ) -> Result<LoginApiResponse, ApiError> {
        let url = Self::endpoint(api_url, "/v1/login");
        let payload = LoginApiRequest {
            email: email.to_owned(),
            password: password.to_owned(),
            device_id: device_id.to_owned(),
            device_info: self.resolve_device_info(),
        };
        let resp = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .send_json(&payload)
            .map_err(Self::map_transport_err)?;
        let parsed: LoginApiResponse = Self::handle_json_response(resp)?;
        if parsed.token.trim().is_empty() || parsed.account.trim().is_empty() {
            return Err(ApiError::Protocol(
                "Server returned incomplete login credentials.".to_owned(),
            ));
        }
        Ok(parsed)
    }

    fn get_config(&self, api_url: &str, token: &str) -> Result<ConfigApiResponse, ApiError> {
        let url = Self::endpoint(api_url, "/v1/config");
        let resp = self
            .agent
            .get(&url)
            .header("Accept", "application/json")
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .map_err(Self::map_transport_err)?;
        Self::handle_json_response(resp)
    }

    fn post_report(
        &self,
        api_url: &str,
        token: &str,
        report: &TrafficReport,
    ) -> Result<(), ApiError> {
        let url = Self::endpoint(api_url, "/v1/reports");
        let resp = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .header("Authorization", &format!("Bearer {token}"))
            .send_json(report)
            .map_err(Self::map_transport_err)?;
        Self::handle_empty_or_ok_response(resp)
    }

    fn post_diagnostics(
        &self,
        api_url: &str,
        token: &str,
        connections: &[DiagnosticConnection],
    ) -> Result<(), ApiError> {
        let url = Self::endpoint(api_url, "/v1/diagnostics");
        let payload = DiagnosticsApiRequest { connections };
        // Serialize compact JSON directly (not `send_json`, which pretty-prints in ureq v3)
        // so batch byte size strictly matches our <64 KiB wire budget.
        let body = serde_json::to_vec(&payload)
            .map_err(|e| ApiError::Protocol(format!("Failed to serialize diagnostics batch: {e}")))?;
        let resp = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {token}"))
            .send(body.as_slice())
            .map_err(Self::map_transport_err)?;
        Self::handle_empty_or_ok_response(resp)
    }

    fn logout(&self, api_url: &str, token: &str) -> Result<(), ApiError> {
        let url = Self::endpoint(api_url, "/v1/logout");
        let resp = self
            .agent
            .post(&url)
            .header("Accept", "application/json")
            .header("Authorization", &format!("Bearer {token}"))
            .send_json(serde_json::json!({}))
            .map_err(Self::map_transport_err)?;
        Self::handle_empty_or_ok_response(resp)
    }
}
