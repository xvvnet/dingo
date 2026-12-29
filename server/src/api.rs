use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task;
use url::{Host, Url};
use uuid::Uuid;

use crate::connection::Connection;
use crate::crypto::{
    dummy_verify_password, generate_session_token, hash_session_token, verify_password,
    AdminTokenVerifier, ProfileSigner,
};
use crate::i18n::{ApiMessage, Locale};
use crate::realtime::{handle_ws_connection, RealtimeHub, MAX_WS_MESSAGE_BYTES};
use crate::resources::ResourceProxy;
use crate::updates::{self, UpdateProxy};
use crate::store::{
    DiagnosticsOrigin,
    normalize_email, now_secs, sanitize_device_info, validate_device_id, AuthenticatedSession,
    DiagnosticConnectionInput, ReportInput, ReportInsertOutcome, Store, StoreError,
    MAX_DIAGNOSTIC_BATCH,
};

pub const DEFAULT_CONFIG_TTL_SECS: i64 = 86_400;
const MAX_API_BODY_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_CONCURRENT_LOGINS: usize = 4;
pub const DEFAULT_MAX_IN_FLIGHT_LOGINS: usize = 16;
pub const DEFAULT_MAX_LOGIN_FAILURES: usize = 10;
pub const DEFAULT_LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_LOGIN_ACCOUNTS: usize = 4096;

#[derive(Debug, Clone)]
pub struct LoginLimiterConfig {
    pub max_concurrent: usize,
    pub max_in_flight: usize,
    pub max_failures_per_account: usize,
    pub failure_window: Duration,
}

impl Default for LoginLimiterConfig {
    fn default() -> Self {
        Self {
            max_concurrent: DEFAULT_MAX_CONCURRENT_LOGINS,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT_LOGINS,
            max_failures_per_account: DEFAULT_MAX_LOGIN_FAILURES,
            failure_window: DEFAULT_LOGIN_FAILURE_WINDOW,
        }
    }
}

/// Bounds parallel Argon2id password verifications and throttles repeated failed logins per
/// account without holding SQLite locks or storing secrets.
pub struct LoginLimiter {
    config: LoginLimiterConfig,
    queue_permits: Arc<Semaphore>,
    verify_permits: Arc<Semaphore>,
    failures: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(LoginLimiterConfig::default())
    }
}

impl LoginLimiter {
    pub fn new(config: LoginLimiterConfig) -> Self {
        let max_concurrent = config.max_concurrent.max(1);
        let max_in_flight = config.max_in_flight.max(max_concurrent);
        Self {
            queue_permits: Arc::new(Semaphore::new(max_in_flight)),
            verify_permits: Arc::new(Semaphore::new(max_concurrent)),
            config: LoginLimiterConfig {
                max_concurrent,
                max_in_flight,
                ..config
            },
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn check_throttled(&self, normalized_email: &str) -> Option<u64> {
        if self.config.max_failures_per_account == 0 {
            return None;
        }
        let now = Instant::now();
        let Ok(mut map) = self.failures.lock() else {
            return None;
        };
        let entries = map.get_mut(normalized_email)?;
        while entries
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= self.config.failure_window)
        {
            entries.pop_front();
        }
        if entries.is_empty() {
            map.remove(normalized_email);
            return None;
        }
        if entries.len() >= self.config.max_failures_per_account {
            let oldest = *entries.front().unwrap_or(&now);
            let remaining = self
                .config
                .failure_window
                .saturating_sub(now.saturating_duration_since(oldest));
            return Some(remaining.as_secs().max(1));
        }
        None
    }

    fn record_failure(&self, normalized_email: &str) {
        if self.config.max_failures_per_account == 0 {
            return;
        }
        let now = Instant::now();
        let Ok(mut map) = self.failures.lock() else {
            return;
        };
        if !map.contains_key(normalized_email) && map.len() >= MAX_TRACKED_LOGIN_ACCOUNTS {
            let window = self.config.failure_window;
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|ts| now.saturating_duration_since(*ts) >= window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_LOGIN_ACCOUNTS {
                if let Some(evict_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&evict_key);
                }
            }
        }
        let entries = map.entry(normalized_email.to_string()).or_default();
        while entries
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= self.config.failure_window)
        {
            entries.pop_front();
        }
        entries.push_back(now);
    }

    fn record_success(&self, normalized_email: &str) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(normalized_email);
        }
    }
}

/// Validate and normalize `DINGO_PUBLIC_URL`: HTTPS required except loopback HTTP,
/// no embedded credentials, query string, fragment, or control characters.
/// Returns the normalized base URL without trailing slashes.
pub fn validate_public_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("DINGO_PUBLIC_URL cannot contain control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DINGO_PUBLIC_URL cannot be empty".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("DINGO_PUBLIC_URL exceeds maximum length of 2048 bytes".to_string());
    }
    if trimmed.contains('@') {
        return Err("DINGO_PUBLIC_URL must not contain credentials".to_string());
    }
    let parsed =
        Url::parse(trimmed).map_err(|e| format!("DINGO_PUBLIC_URL is not a valid URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("DINGO_PUBLIC_URL must not contain credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("DINGO_PUBLIC_URL must not contain query parameters or fragments".to_string());
    }
    let host = parsed
        .host()
        .ok_or_else(|| "DINGO_PUBLIC_URL must specify a host".to_string())?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let is_loopback = match host {
                Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !is_loopback {
                return Err(
                    "DINGO_PUBLIC_URL must use HTTPS (plain HTTP is only allowed for loopback addresses)"
                        .to_string(),
                );
            }
        }
        other => {
            return Err(format!(
                "DINGO_PUBLIC_URL scheme '{other}' is unsupported; use https"
            ));
        }
    }
    let mut normalized = parsed.to_string();
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub signer: Arc<ProfileSigner>,
    pub config_ttl_secs: i64,
    pub admin_token: Option<Arc<AdminTokenVerifier>>,
    pub public_url: Option<String>,
    pub realtime: Arc<RealtimeHub>,
    pub login_limiter: Arc<LoginLimiter>,
    pub update_proxy: Arc<UpdateProxy>,
    pub resource_proxy: Arc<ResourceProxy>,
}

impl AppState {
    pub fn new(
        store: Store,
        signer: Arc<ProfileSigner>,
        config_ttl_secs: i64,
        admin_token: Option<Arc<AdminTokenVerifier>>,
    ) -> Self {
        Self {
            store,
            signer,
            config_ttl_secs,
            admin_token,
            public_url: None,
            realtime: Arc::new(RealtimeHub::default()),
            login_limiter: Arc::new(LoginLimiter::default()),
            update_proxy: Arc::new(UpdateProxy::official()),
            resource_proxy: Arc::default(),
        }
    }

    pub fn with_public_url(mut self, public_url: Option<String>) -> Self {
        self.public_url = public_url;
        self
    }

    pub fn with_realtime(mut self, realtime: Arc<RealtimeHub>) -> Self {
        self.realtime = realtime;
        self
    }

    pub fn with_update_proxy(mut self, update_proxy: Arc<UpdateProxy>) -> Self {
        self.update_proxy = update_proxy;
        self
    }

    pub fn with_login_limiter(mut self, login_limiter: Arc<LoginLimiter>) -> Self {
        self.login_limiter = login_limiter;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub device_id: String,
    #[serde(default)]
    pub device_info: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    pub token: String,
    pub account: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigResponse {
    pub revision: u64,
    pub expires_at: i64,
    pub device_id: String,
    pub yaml: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRequest {
    pub id: String,
    pub revision: u64,
    pub started_at: i64,
    pub ended_at: i64,
    pub uploaded: u64,
    pub downloaded: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportResponse {
    pub ok: bool,
    pub duplicate: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsRequest {
    pub connections: Vec<DiagnosticConnectionEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticConnectionEntry {
    pub id: String,
    pub started_at: i64,
    pub ended_at: i64,
    pub domain: String,
    pub uploaded: u64,
    pub downloaded: u64,
    pub route: Vec<String>,
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    /// Untyped so an unrecognised value never rejects the batch.
    #[serde(default)]
    pub detail: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsResponse {
    pub ok: bool,
    pub accepted: usize,
    pub duplicates: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogoutResponse {
    pub ok: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResponse {
    pub public_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: ApiMessage,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, message: ApiMessage) -> Self {
        Self {
            status,
            message,
            retry_after_secs: None,
        }
    }

    pub(crate) fn bad_request(message: ApiMessage) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub(crate) fn bad_request_store_input(message: String) -> Self {
        Self::bad_request(ApiMessage::StoreInvalidInput {
            message,
            with_prefix: false,
        })
    }

    pub(crate) fn bad_request_store_err(err: StoreError) -> Self {
        match err {
            StoreError::InvalidInput(message) => Self::bad_request(ApiMessage::StoreInvalidInput {
                message,
                with_prefix: true,
            }),
            other => Self::bad_request(ApiMessage::StoreInvalidInput {
                message: other.to_string(),
                with_prefix: false,
            }),
        }
    }

    pub(crate) fn unauthorized(message: ApiMessage) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub(crate) fn not_found(message: ApiMessage) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub(crate) fn conflict(message: ApiMessage) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub(crate) fn too_many_requests(message: ApiMessage, retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message,
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }

    pub(crate) fn service_unavailable(message: ApiMessage) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiMessage::InternalServerError,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(ErrorResponse {
                error: self.message.render(Locale::En),
            }),
        )
            .into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        if let Some(secs) = self.retry_after_secs {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
        }
        resp.extensions_mut().insert(self.message);
        resp
    }
}

async fn localize_error_response(req: Request, next: Next) -> Response {
    let locale = Locale::from_headers(req.headers());
    let mut resp = next.run(req).await;
    let Some(message) = resp.extensions_mut().remove::<ApiMessage>() else {
        return resp;
    };
    if locale == Locale::En {
        return resp;
    }
    let status = resp.status();
    let mut headers = resp.headers().clone();
    headers.remove(CONTENT_LENGTH);
    let mut localized = (
        status,
        Json(ErrorResponse {
            error: message.render(locale),
        }),
    )
        .into_response();
    for (name, value) in headers {
        if let Some(name) = name {
            localized.headers_mut().insert(name, value);
        }
    }
    localized
}

struct AuthSession(AuthenticatedSession, String);

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(raw_header) = parts.headers.get(AUTHORIZATION) else {
            return Err(ApiError::unauthorized(
                ApiMessage::MissingAuthorizationHeader,
            ));
        };
        let Ok(header_str) = raw_header.to_str() else {
            return Err(ApiError::unauthorized(
                ApiMessage::InvalidAuthorizationHeader,
            ));
        };
        let Some(token) = parse_bearer_token(header_str) else {
            return Err(ApiError::unauthorized(ApiMessage::InvalidBearerToken));
        };

        let token_hash = hash_session_token(token);
        let lookup_hash = token_hash.clone();
        let store = state.store.clone();
        let session = task::spawn_blocking(move || store.authenticate_token_hash(&lookup_hash))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(|_| ApiError::internal())?;

        match session {
            Some(s) => Ok(AuthSession(s, token_hash)),
            None => Err(ApiError::unauthorized(ApiMessage::Unauthorized)),
        }
    }
}

pub(crate) fn parse_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    if trimmed.len() <= 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(7);
    if !scheme.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return None;
    }
    Some(token)
}

/// Serve the result with [`crate::connection::serve`]; the resource proxy needs its connections.
pub fn build_router(state: AppState) -> Router {
    let client_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/service", get(get_service))
        .route("/v1/login", post(login))
        .route("/v1/config", get(get_config))
        .route("/v1/events", get(ws_events))
        .route("/v1/reports", post(post_report))
        .route("/v1/diagnostics", post(post_diagnostics))
        .route("/v1/logout", post(logout))
        .route("/v1/resources/proxy", get(proxy_resource))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        // Public, read-only reverse proxy of the official update feed (`crate::updates`).
        .route("/v1/updates/latest.json", get(updates::latest_manifest))
        .route("/v1/updates/latest.json.sig", get(updates::latest_signature))
        .route("/v1/updates/{tag}/{asset}", get(updates::versioned_asset));

    let router = if state.admin_token.is_some() {
        client_routes.merge(crate::admin::build_admin_router())
    } else {
        client_routes
    };

    router
        .layer(middleware::from_fn(localize_error_response))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthResponse { status: "ok" }))
}

async fn get_service(State(state): State<AppState>) -> Response {
    let mut resp = (
        StatusCode::OK,
        Json(ServiceResponse {
            public_key: state.signer.public_key_base64(),
        }),
    )
        .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

fn has_query_token(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        key.eq_ignore_ascii_case("token") || key.eq_ignore_ascii_case("access_token")
    })
}

async fn ws_events(
    State(state): State<AppState>,
    AuthSession(session, token_hash): AuthSession,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if has_query_token(uri.query()) {
        return Err(ApiError::bad_request(ApiMessage::TokenNotAllowedInUrl));
    }
    if !state.realtime.can_accept(&session) {
        return Err(ApiError::service_unavailable(ApiMessage::ServerBusy));
    }
    let store = state.store.clone();
    let hub = state.realtime.clone();
    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            handle_ws_connection(socket, session, token_hash, store, hub)
        }))
}

async fn proxy_resource(
    State(state): State<AppState>,
    AuthSession(session, _): AuthSession,
    ConnectInfo(connection): ConnectInfo<Connection>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    state
        .resource_proxy
        .serve(&connection, session.user_id, method, uri.query(), &headers)
        .await
}

async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let normalized_email =
        normalize_email(&req.email).map_err(ApiError::bad_request_store_err)?;
    if req.password.is_empty() {
        return Err(ApiError::bad_request(ApiMessage::PasswordEmpty));
    }
    validate_device_id(&req.device_id).map_err(ApiError::bad_request_store_err)?;

    if let Some(retry_after) = state.login_limiter.check_throttled(&normalized_email) {
        return Err(ApiError::too_many_requests(
            ApiMessage::TooManyLoginAttempts,
            retry_after,
        ));
    }

    let _queue_permit = state
        .login_limiter
        .queue_permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests(ApiMessage::TooManyLoginAttempts, 1))?;

    let _verify_permit = state
        .login_limiter
        .verify_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal())?;

    // Re-check after waiting for a verify permit in case parallel attempts hit the threshold.
    if let Some(retry_after) = state.login_limiter.check_throttled(&normalized_email) {
        return Err(ApiError::too_many_requests(
            ApiMessage::TooManyLoginAttempts,
            retry_after,
        ));
    }

    let store = state.store.clone();
    let password = req.password;
    let device_id = req.device_id;
    let device_info = req.device_info.as_ref().and_then(sanitize_device_info);
    let email_for_db = normalized_email.clone();
    let device_id_for_db = device_id.clone();

    let outcome = task::spawn_blocking(move || -> Result<(LoginResponse, i64, i64), ApiError> {
        let user_opt = store
            .get_user_by_email(&email_for_db)
            .map_err(|_| ApiError::internal())?;

        let Some(user) = user_opt else {
            dummy_verify_password(&password);
            return Err(ApiError::unauthorized(ApiMessage::InvalidCredentials));
        };

        // Always run password verification outside the SQLite mutex.
        let valid = verify_password(&password, &user.password_hash);
        if !valid || user.disabled {
            return Err(ApiError::unauthorized(ApiMessage::InvalidCredentials));
        }

        let token = generate_session_token();
        let token_hash = hash_session_token(&token);

        let session_id = store
            .create_device_session_with_info(
                user.id,
                &device_id_for_db,
                &token_hash,
                device_info.as_ref(),
            )
            .map_err(|e| match e {
                StoreError::InvalidInput(msg) => ApiError::bad_request_store_input(msg),
                _ => ApiError::internal(),
            })?;

        Ok((
            LoginResponse {
                token,
                account: user.email,
            },
            user.id,
            session_id,
        ))
    })
    .await
    .map_err(|_| ApiError::internal())?;

    match outcome {
        Ok((result, user_id, new_session_id)) => {
            state.login_limiter.record_success(&normalized_email);
            state
                .realtime
                .notify_device_session_rotated(user_id, &device_id, new_session_id);
            let mut resp = (StatusCode::OK, Json(result)).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(resp)
        }
        Err(err) => {
            if err.status == StatusCode::UNAUTHORIZED {
                state.login_limiter.record_failure(&normalized_email);
            }
            Err(err)
        }
    }
}

async fn get_config(
    State(state): State<AppState>,
    AuthSession(session, _): AuthSession,
) -> Result<Response, ApiError> {
    let store = state.store.clone();
    let signer = state.signer.clone();
    let ttl_secs = state.config_ttl_secs.max(1);

    let response = task::spawn_blocking(move || -> Result<ConfigResponse, ApiError> {
        let profile = store
            .get_profile_by_user_id(session.user_id)
            .map_err(|_| ApiError::internal())?
            .ok_or_else(|| ApiError::not_found(ApiMessage::ProfileNotConfigured))?;

        let expires_at = now_secs().saturating_add(ttl_secs);
        let signature = signer.sign_config(
            &session.device_id,
            profile.revision,
            expires_at,
            &profile.yaml,
        );

        Ok(ConfigResponse {
            revision: profile.revision,
            expires_at,
            device_id: session.device_id,
            yaml: profile.yaml,
            signature,
        })
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let mut resp = (StatusCode::OK, Json(response)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn post_report(
    State(state): State<AppState>,
    AuthSession(session, _): AuthSession,
    Json(req): Json<ReportRequest>,
) -> Result<Response, ApiError> {
    let parsed_uuid = Uuid::parse_str(req.id.trim())
        .map_err(|_| ApiError::bad_request(ApiMessage::ReportIdInvalidUuid))?;

    if req.started_at < 0 || req.ended_at < req.started_at {
        return Err(ApiError::bad_request(ApiMessage::InvalidIntervalTimestamps));
    }

    let input = ReportInput {
        report_id: parsed_uuid.hyphenated().to_string(),
        user_id: session.user_id,
        device_id: session.device_id,
        revision: req.revision,
        started_at_ms: req.started_at,
        ended_at_ms: req.ended_at,
        uploaded_bytes: req.uploaded,
        downloaded_bytes: req.downloaded,
    };

    let store = state.store.clone();
    let outcome = task::spawn_blocking(move || store.record_report(&input))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| match e {
            StoreError::ReportConflict => ApiError::conflict(ApiMessage::ReportIdAlreadyExists),
            StoreError::InvalidInput(msg) => ApiError::bad_request_store_input(msg),
            _ => ApiError::internal(),
        })?;

    let body = ReportResponse {
        ok: true,
        duplicate: outcome == ReportInsertOutcome::Duplicate,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn post_diagnostics(
    State(state): State<AppState>,
    AuthSession(session, _): AuthSession,
    Json(req): Json<DiagnosticsRequest>,
) -> Result<Response, ApiError> {
    if req.connections.len() > MAX_DIAGNOSTIC_BATCH {
        return Err(ApiError::bad_request(ApiMessage::DiagnosticsBatchTooLarge(
            MAX_DIAGNOSTIC_BATCH,
        )));
    }

    let mut items = Vec::with_capacity(req.connections.len());
    for entry in req.connections {
        if entry.ended_at <= 0 {
            return Err(ApiError::bad_request(
                ApiMessage::DiagnosticSampleMustBeEnded,
            ));
        }
        items.push(DiagnosticConnectionInput {
            sample_id: entry.id,
            started_at_ms: entry.started_at,
            ended_at_ms: entry.ended_at,
            domain: entry.domain,
            uploaded_bytes: entry.uploaded,
            downloaded_bytes: entry.downloaded,
            route: entry.route,
            rule: entry.rule,
            policy: entry.policy,
            outbound: entry.outbound,
            network: entry.network,
            status: entry.status,
            latency_ms: entry.latency_ms,
            detail: entry.detail,
        });
    }

    let store = state.store.clone();
    let origin = DiagnosticsOrigin {
        session_id: session.session_id,
        config_revision: state.realtime.reported_revision(
            session.user_id,
            &session.device_id,
            session.session_id,
        ),
    };
    let outcome = task::spawn_blocking(move || {
        store.record_session_diagnostics(session.user_id, &session.device_id, origin, &items)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|e| match e {
        StoreError::InvalidInput(msg) => ApiError::bad_request_store_input(msg),
        _ => ApiError::internal(),
    })?;

    let body = DiagnosticsResponse {
        ok: true,
        accepted: outcome.accepted,
        duplicates: outcome.duplicates,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn logout(
    State(state): State<AppState>,
    AuthSession(session, _): AuthSession,
    body: Bytes,
) -> Result<Response, ApiError> {
    // Contract specifies `{}`; accept empty body or any valid JSON object.
    if !body.is_empty() {
        let parsed: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| ApiError::bad_request(ApiMessage::LogoutBodyMustBeJsonObject))?;
        if !parsed.is_object() {
            return Err(ApiError::bad_request(ApiMessage::LogoutBodyMustBeJsonObject));
        }
    }

    let store = state.store.clone();
    let session_id = session.session_id;
    task::spawn_blocking(move || store.revoke_session_by_id(session_id))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())?;

    state.realtime.notify_session_revoked(session_id);

    let mut resp = (StatusCode::OK, Json(LogoutResponse { ok: true })).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}
