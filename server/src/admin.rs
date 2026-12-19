use std::collections::HashSet;
use std::sync::OnceLock;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::task;

use crate::api::{parse_bearer_token, validate_public_url, ApiError, AppState};
use crate::config_compiler::{
    sanitize_draft_structure, validate_and_compile, ConfigError, ManagedConfig,
};
use crate::crypto::{hash_password, sha256_base64};
use crate::i18n::ApiMessage;
use crate::realtime::LiveDeviceDto;
use crate::store::{
    normalize_email, now_ms, validate_device_id, ConnectionsQuery, DeviceInfo, StatsQuery,
    StoreError,
};

const MAX_ADMIN_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;
const DEFAULT_STATS_BUCKET_MS: i64 = 3_600_000;
const DEFAULT_CONNECTIONS_LIMIT: usize = 50;
const MAX_CONNECTIONS_LIMIT: usize = 500;

const ADMIN_INDEX_HTML: &str = include_str!("../../admin-ui/dist/index.html");
const ADMIN_LEGACY_INDEX_HTML: &str = include_str!("../../admin/index.html");
const ADMIN_UI_JS: &str = include_str!("../../admin-ui/dist/assets/admin.js");
const ADMIN_UI_CSS: &str = include_str!("../../admin-ui/dist/assets/admin.css");
const ADMIN_EDITOR_JS: &str = include_str!("../../admin/editor.js");

static ADMIN_INDEX_CSP: OnceLock<HeaderValue> = OnceLock::new();
static ADMIN_LEGACY_CSP: OnceLock<HeaderValue> = OnceLock::new();

fn build_csp_for_html(html: &str) -> String {
    let hashes = extract_inline_script_sha256_hashes(html);
    let script_src = if hashes.is_empty() {
        "'self'".to_string()
    } else {
        let mut parts = Vec::with_capacity(hashes.len() + 1);
        parts.push("'self'".to_string());
        for h in hashes {
            parts.push(format!("'sha256-{h}'"));
        }
        parts.join(" ")
    };
    let style_src = if html.to_ascii_lowercase().contains("<style") {
        "'self' 'unsafe-inline'"
    } else {
        "'self'"
    };
    format!(
        "default-src 'self'; script-src {script_src}; style-src {style_src}; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
}

/// Extract base64 SHA-256 digests of every inline `<script>...</script>` block in `html`
/// (normalizing `\r\n` to `\n` per HTML/CSP3 spec).
fn extract_inline_script_sha256_hashes(html: &str) -> Vec<String> {
    let normalized = html.replace("\r\n", "\n");
    let lower = normalized.to_ascii_lowercase();
    let mut hashes = Vec::new();
    let mut pos = 0usize;

    while let Some(rel_start) = lower[pos..].find("<script") {
        let tag_start = pos + rel_start;
        let after_keyword = tag_start + "<script".len();
        if let Some(next_ch) = normalized[after_keyword..].chars().next() {
            if !next_ch.is_ascii_whitespace() && next_ch != '>' && next_ch != '/' {
                pos = after_keyword;
                continue;
            }
        }
        let Some(rel_gt) = normalized[after_keyword..].find('>') else {
            break;
        };
        let open_end = after_keyword + rel_gt;
        let open_tag_attrs = &lower[after_keyword..open_end];
        let content_start = open_end + 1;

        let Some(rel_close) = lower[content_start..].find("</script>") else {
            break;
        };
        let content_end = content_start + rel_close;

        let has_src = open_tag_attrs
            .split_whitespace()
            .any(|tok| tok == "src" || tok.starts_with("src="))
            || open_tag_attrs.contains(" src=");

        if !has_src {
            let content = &normalized[content_start..content_end];
            if !content.is_empty() {
                hashes.push(sha256_base64(content.as_bytes()));
            }
        }

        pos = content_end + "</script>".len();
    }

    hashes
}

fn admin_index_csp() -> HeaderValue {
    ADMIN_INDEX_CSP
        .get_or_init(|| {
            let policy = build_csp_for_html(ADMIN_INDEX_HTML);
            HeaderValue::from_str(&policy).expect("valid CSP header value")
        })
        .clone()
}

fn admin_legacy_csp() -> HeaderValue {
    ADMIN_LEGACY_CSP
        .get_or_init(|| {
            let policy = build_csp_for_html(ADMIN_LEGACY_INDEX_HTML);
            HeaderValue::from_str(&policy).expect("valid legacy CSP header value")
        })
        .clone()
}

struct AdminAuth;

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(verifier) = state.admin_token.as_ref() else {
            return Err(ApiError::not_found(ApiMessage::AdminInterfaceDisabled));
        };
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
        if !verifier.verify(token) {
            return Err(ApiError::unauthorized(ApiMessage::Unauthorized));
        }
        Ok(AdminAuth)
    }
}

struct AdminJson<T>(T);

impl<S, T> FromRequest<S> for AdminJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(AdminJson(val)),
            Err(rejection) => {
                let raw = rejection.body_text();
                let (status, message) = match &rejection {
                    JsonRejection::BytesRejection(b)
                        if b.status() == StatusCode::PAYLOAD_TOO_LARGE =>
                    {
                        (StatusCode::PAYLOAD_TOO_LARGE, ApiMessage::PayloadTooLarge(raw))
                    }
                    JsonRejection::JsonDataError(_) => {
                        (StatusCode::BAD_REQUEST, ApiMessage::JsonDataError(raw))
                    }
                    JsonRejection::JsonSyntaxError(_) => {
                        (StatusCode::BAD_REQUEST, ApiMessage::JsonSyntaxError(raw))
                    }
                    JsonRejection::MissingJsonContentType(_) => {
                        (StatusCode::BAD_REQUEST, ApiMessage::MissingJsonContentType(raw))
                    }
                    _ => (StatusCode::BAD_REQUEST, ApiMessage::JsonOther(raw)),
                };
                Err(ApiError::new(status, message))
            }
        }
    }
}

struct AdminQuery<T>(T);

impl<S, T> FromRequestParts<S> for AdminQuery<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(val)) => Ok(AdminQuery(val)),
            Err(rejection) => {
                let msg = match rejection {
                    QueryRejection::FailedToDeserializeQueryString(e) => e.body_text(),
                    other => other.body_text(),
                };
                Err(ApiError::bad_request(ApiMessage::QueryInvalid(msg)))
            }
        }
    }
}

pub fn build_admin_router() -> Router<AppState> {
    let api_routes = Router::new()
        .route("/service", get(get_service))
        .route("/live", get(get_live))
        .route("/users", get(list_users).post(create_user))
        .route("/users/update", post(update_user))
        .route("/devices", get(list_devices))
        .route("/devices/revoke", post(revoke_device))
        .route("/stats", get(get_stats))
        .route("/connections", get(get_connections))
        .route("/config", get(get_config).put(put_config))
        .route("/config/preview", post(preview_config))
        .route("/config/publish", post(publish_config))
        .layer(DefaultBodyLimit::max(MAX_ADMIN_BODY_BYTES));

    Router::new()
        .route("/admin", get(redirect_admin_root))
        .route("/admin/", get(serve_admin_index))
        .route("/admin/legacy", get(redirect_admin_legacy_root))
        .route("/admin/legacy/", get(serve_admin_legacy_index))
        .route("/admin/assets/admin.js", get(serve_admin_ui_js))
        .route("/admin/assets/admin.css", get(serve_admin_ui_css))
        .route("/admin/editor.js", get(serve_admin_editor_js))
        .nest("/admin/api", api_routes)
}

fn apply_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}

fn json_no_store<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

async fn redirect_admin_root() -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    let headers = resp.headers_mut();
    headers.insert(LOCATION, HeaderValue::from_static("/admin/"));
    apply_security_headers(headers);
    resp
}

async fn serve_admin_index() -> Response {
    let mut resp = (StatusCode::OK, ADMIN_INDEX_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CONTENT_SECURITY_POLICY, admin_index_csp());
    apply_security_headers(headers);
    resp
}

async fn redirect_admin_legacy_root() -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    let headers = resp.headers_mut();
    headers.insert(LOCATION, HeaderValue::from_static("/admin/legacy/"));
    apply_security_headers(headers);
    resp
}

async fn serve_admin_legacy_index() -> Response {
    let mut resp = (StatusCode::OK, ADMIN_LEGACY_INDEX_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CONTENT_SECURITY_POLICY, admin_legacy_csp());
    apply_security_headers(headers);
    resp
}

async fn serve_admin_ui_js() -> Response {
    let mut resp = (StatusCode::OK, ADMIN_UI_JS).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    apply_security_headers(headers);
    resp
}

async fn serve_admin_ui_css() -> Response {
    let mut resp = (StatusCode::OK, ADMIN_UI_CSS).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"));
    apply_security_headers(headers);
    resp
}

async fn serve_admin_editor_js() -> Response {
    let mut resp = (StatusCode::OK, ADMIN_EDITOR_JS).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    apply_security_headers(headers);
    resp
}

// ---------------------------------------------------------------------------
// Query helpers
// ---------------------------------------------------------------------------

fn deserialize_opt_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => s
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn deserialize_opt_usize<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => s
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn clean_opt_str(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn clean_filter_str(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        if s.chars().any(char::is_control) {
            Some(s)
        } else {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
    })
}

fn parse_watch_param(raw: Option<&str>) -> Result<bool, ApiError> {
    let Some(s) = raw else {
        return Ok(false);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
        Ok(false)
    } else if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
        Ok(true)
    } else {
        Err(ApiError::bad_request(ApiMessage::InvalidWatchParam))
    }
}

fn validate_time_window(from: Option<i64>, to: Option<i64>) -> Result<(), ApiError> {
    if let Some(f) = from {
        if f < 0 {
            return Err(ApiError::bad_request(ApiMessage::FromMustBeNonNegative));
        }
    }
    if let Some(t) = to {
        if t < 0 {
            return Err(ApiError::bad_request(ApiMessage::ToMustBeNonNegative));
        }
    }
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(ApiError::bad_request(ApiMessage::FromMustBeLeTo));
        }
    }
    Ok(())
}

fn validate_user_password(password: &str) -> Result<(), ApiError> {
    if password.is_empty() {
        return Err(ApiError::bad_request(ApiMessage::PasswordEmpty));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::bad_request(ApiMessage::PasswordTooLong(
            MAX_PASSWORD_BYTES,
        )));
    }
    if password.chars().any(char::is_control) {
        return Err(ApiError::bad_request(ApiMessage::PasswordControlChars));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceInfoResponse {
    public_url: Option<String>,
    public_key: String,
    version: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveQueryParams {
    #[serde(default)]
    watch: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveResponse {
    devices: Vec<LiveDeviceDto>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OkResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminUserDto {
    email: String,
    disabled: bool,
    revision: u64,
    created_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UsersListResponse {
    users: Vec<AdminUserDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUserRequest {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateUserRequest {
    email: String,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevicesQueryParams {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminDeviceDto {
    email: String,
    device_id: String,
    created_at: i64,
    last_seen_at: Option<i64>,
    revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_info: Option<DeviceInfo>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DevicesListResponse {
    devices: Vec<AdminDeviceDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevokeDeviceRequest {
    email: String,
    device_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatsQueryParams {
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    from: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    to: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    bucket: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SeriesPointDto {
    at: i64,
    uploaded: u64,
    downloaded: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TopUserDto {
    email: String,
    uploaded: u64,
    downloaded: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TopRouteDto {
    route: String,
    uploaded: u64,
    downloaded: u64,
    count: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TopDomainDto {
    domain: String,
    uploaded: u64,
    downloaded: u64,
    count: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatsResponse {
    uploaded: u64,
    downloaded: u64,
    reports: i64,
    active_devices: i64,
    series: Vec<SeriesPointDto>,
    top_users: Vec<TopUserDto>,
    top_routes: Vec<TopRouteDto>,
    top_domains: Vec<TopDomainDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsQueryParams {
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    from: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    to: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    outbound: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    offset: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionItemDto {
    email: String,
    device_id: String,
    started_at: i64,
    ended_at: i64,
    domain: String,
    route: Vec<String>,
    uploaded: u64,
    downloaded: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outbound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsResponse {
    total: u64,
    connections: Vec<ConnectionItemDto>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDraftResponse {
    version: u64,
    config: ManagedConfig,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutConfigRequest {
    version: u64,
    config: ManagedConfig,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewConfigRequest {
    config: ManagedConfig,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewConfigResponse {
    yaml: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishConfigRequest {
    version: u64,
    emails: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishTargetDto {
    email: String,
    revision: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishConfigResponse {
    published: usize,
    targets: Vec<PublishTargetDto>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_service(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> Result<Response, ApiError> {
    let public_url = state
        .public_url
        .as_deref()
        .and_then(|u| validate_public_url(u).ok());
    let body = ServiceInfoResponse {
        public_url,
        public_key: state.signer.public_key_base64(),
        version: env!("CARGO_PKG_VERSION"),
    };
    Ok(json_no_store(StatusCode::OK, &body))
}

async fn get_live(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminQuery(params): AdminQuery<LiveQueryParams>,
) -> Result<Response, ApiError> {
    let watch = parse_watch_param(params.watch.as_deref())?;
    if watch {
        state.realtime.touch_watch();
    }

    let store = state.store.clone();
    let realtime = state.realtime.clone();
    let devices = task::spawn_blocking(move || realtime.build_live_snapshot(&store))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())?;

    Ok(json_no_store(StatusCode::OK, &LiveResponse { devices }))
}

async fn list_users(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> Result<Response, ApiError> {
    let store = state.store.clone();
    let rows = task::spawn_blocking(move || store.list_users())
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())?;

    let users = rows
        .into_iter()
        .map(|u| AdminUserDto {
            email: u.email,
            disabled: u.disabled,
            revision: u.profile_revision.unwrap_or(0),
            created_at: u.created_at_ms,
        })
        .collect();

    Ok(json_no_store(StatusCode::OK, &UsersListResponse { users }))
}

async fn create_user(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<CreateUserRequest>,
) -> Result<Response, ApiError> {
    validate_user_password(&req.password)?;
    let store = state.store.clone();
    let email = req.email;
    let password = req.password;

    task::spawn_blocking(move || -> Result<(), ApiError> {
        // Argon2id hashing stays outside the SQLite mutex.
        let password_hash = hash_password(&password).map_err(|_| ApiError::internal())?;
        store
            .create_user(&email, &password_hash)
            .map_err(|e| match e {
                StoreError::UserAlreadyExists(m) => {
                    ApiError::conflict(ApiMessage::UserAlreadyExists(m))
                }
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })?;
        Ok(())
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(json_no_store(StatusCode::OK, &OkResponse { ok: true }))
}

async fn update_user(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<UpdateUserRequest>,
) -> Result<Response, ApiError> {
    if req.disabled.is_none() && req.password.is_none() {
        return Err(ApiError::bad_request(ApiMessage::UpdateUserFieldsRequired));
    }
    if let Some(ref pw) = req.password {
        validate_user_password(pw)?;
    }

    let store = state.store.clone();
    let email = req.email;
    let disabled = req.disabled;
    let password = req.password;
    let should_revoke = disabled == Some(true) || password.is_some();

    let revoked_user_id = task::spawn_blocking(move || -> Result<Option<i64>, ApiError> {
        let password_hash = match password {
            Some(pw) => Some(hash_password(&pw).map_err(|_| ApiError::internal())?),
            None => None,
        };
        store
            .update_user_admin(&email, disabled, password_hash.as_deref())
            .map_err(|e| match e {
                StoreError::UserNotFound(m) => ApiError::not_found(ApiMessage::UserNotFound(m)),
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })?;
        if should_revoke {
            let uid = store
                .get_user_by_email(&email)
                .ok()
                .flatten()
                .map(|u| u.id);
            Ok(uid)
        } else {
            Ok(None)
        }
    })
    .await
    .map_err(|_| ApiError::internal())??;

    if let Some(uid) = revoked_user_id {
        state.realtime.notify_user_revoked(uid);
    }

    Ok(json_no_store(StatusCode::OK, &OkResponse { ok: true }))
}

async fn list_devices(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminQuery(query): AdminQuery<DevicesQueryParams>,
) -> Result<Response, ApiError> {
    let email = clean_opt_str(query.email);
    let store = state.store.clone();

    let rows = task::spawn_blocking(move || {
        store
            .list_admin_devices(email.as_deref())
            .map_err(|e| match e {
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let devices = rows
        .into_iter()
        .map(|d| AdminDeviceDto {
            email: d.email,
            device_id: d.device_id,
            created_at: d.created_at_ms,
            last_seen_at: d.last_seen_at_ms,
            revoked: d.revoked,
            device_info: d.device_info,
        })
        .collect();

    Ok(json_no_store(
        StatusCode::OK,
        &DevicesListResponse { devices },
    ))
}

async fn revoke_device(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<RevokeDeviceRequest>,
) -> Result<Response, ApiError> {
    let store = state.store.clone();
    let email = req.email;
    let device_id = req.device_id;
    let device_id_for_notify = device_id.clone();

    let revoked_user_id = task::spawn_blocking(move || -> Result<Option<i64>, ApiError> {
        store
            .revoke_user_device_checked(&email, &device_id)
            .map_err(|e| match e {
                StoreError::UserNotFound(m) => ApiError::not_found(ApiMessage::UserNotFound(m)),
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })?;
        Ok(store.get_user_by_email(&email).ok().flatten().map(|u| u.id))
    })
    .await
    .map_err(|_| ApiError::internal())??;

    if let Some(uid) = revoked_user_id {
        state
            .realtime
            .notify_device_revoked(uid, &device_id_for_notify);
    }

    Ok(json_no_store(StatusCode::OK, &OkResponse { ok: true }))
}

async fn get_stats(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminQuery(params): AdminQuery<StatsQueryParams>,
) -> Result<Response, ApiError> {
    validate_time_window(params.from, params.to)?;
    let bucket_ms = params.bucket.unwrap_or(DEFAULT_STATS_BUCKET_MS);
    if bucket_ms <= 0 {
        return Err(ApiError::bad_request(ApiMessage::BucketMustBePositive));
    }
    let email = clean_opt_str(params.email);
    let device_id = clean_opt_str(params.device_id);
    if let Some(ref did) = device_id {
        validate_device_id(did).map_err(ApiError::bad_request_store_err)?;
    }

    let query = StatsQuery {
        from_ms: params.from,
        to_ms: params.to,
        bucket_ms,
        email,
        device_id,
    };
    let store = state.store.clone();

    let stats = task::spawn_blocking(move || {
        store.admin_stats(&query, now_ms()).map_err(|e| match e {
            StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
            _ => ApiError::internal(),
        })
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let body = StatsResponse {
        uploaded: stats.uploaded_bytes,
        downloaded: stats.downloaded_bytes,
        reports: stats.reports,
        active_devices: stats.active_devices,
        series: stats
            .series
            .into_iter()
            .map(|p| SeriesPointDto {
                at: p.at_ms,
                uploaded: p.uploaded_bytes,
                downloaded: p.downloaded_bytes,
            })
            .collect(),
        top_users: stats
            .top_users
            .into_iter()
            .map(|u| TopUserDto {
                email: u.email,
                uploaded: u.uploaded_bytes,
                downloaded: u.downloaded_bytes,
            })
            .collect(),
        top_routes: stats
            .top_routes
            .into_iter()
            .map(|r| TopRouteDto {
                route: r.route,
                uploaded: r.uploaded_bytes,
                downloaded: r.downloaded_bytes,
                count: r.count,
            })
            .collect(),
        top_domains: stats
            .top_domains
            .into_iter()
            .map(|d| TopDomainDto {
                domain: d.domain,
                uploaded: d.uploaded_bytes,
                downloaded: d.downloaded_bytes,
                count: d.count,
            })
            .collect(),
    };

    Ok(json_no_store(StatusCode::OK, &body))
}

async fn get_connections(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminQuery(params): AdminQuery<ConnectionsQueryParams>,
) -> Result<Response, ApiError> {
    validate_time_window(params.from, params.to)?;
    let email = clean_opt_str(params.email);
    let device_id = clean_opt_str(params.device_id);
    if let Some(ref did) = device_id {
        validate_device_id(did).map_err(ApiError::bad_request_store_err)?;
    }
    let domain = clean_filter_str(params.domain);
    let route = clean_filter_str(params.route);
    let rule = clean_filter_str(params.rule);
    let policy = clean_filter_str(params.policy);
    let outbound = clean_filter_str(params.outbound);
    let network = clean_filter_str(params.network);
    let status = clean_filter_str(params.status);
    let limit = match params.limit {
        Some(0) => return Err(ApiError::bad_request(ApiMessage::LimitMustBeAtLeastOne)),
        Some(n) => n.min(MAX_CONNECTIONS_LIMIT),
        None => DEFAULT_CONNECTIONS_LIMIT,
    };
    let offset = params.offset.unwrap_or(0);

    let query = ConnectionsQuery {
        from_ms: params.from,
        to_ms: params.to,
        email,
        device_id,
        domain,
        route,
        rule,
        policy,
        outbound,
        network,
        status,
        limit,
        offset,
    };
    let store = state.store.clone();

    let page = task::spawn_blocking(move || {
        store
            .list_admin_connections(&query, now_ms())
            .map_err(|e| match e {
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let body = ConnectionsResponse {
        total: page.total,
        connections: page
            .connections
            .into_iter()
            .map(|c| ConnectionItemDto {
                email: c.email,
                device_id: c.device_id,
                started_at: c.started_at_ms,
                ended_at: c.ended_at_ms,
                domain: c.domain,
                route: c.route,
                uploaded: c.uploaded_bytes,
                downloaded: c.downloaded_bytes,
                rule: c.rule,
                policy: c.policy,
                outbound: c.outbound,
                network: c.network,
                status: c.status,
                latency_ms: c.latency_ms,
            })
            .collect(),
    };

    Ok(json_no_store(StatusCode::OK, &body))
}

async fn get_config(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> Result<Response, ApiError> {
    let store = state.store.clone();
    let resp = task::spawn_blocking(move || -> Result<ConfigDraftResponse, ApiError> {
        match store.get_config_draft().map_err(|_| ApiError::internal())? {
            Some(rec) => {
                let config: ManagedConfig =
                    serde_json::from_str(&rec.draft_json).map_err(|_| ApiError::internal())?;
                Ok(ConfigDraftResponse {
                    version: rec.version,
                    config,
                })
            }
            None => Ok(ConfigDraftResponse {
                version: 0,
                config: ManagedConfig::default(),
            }),
        }
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(json_no_store(StatusCode::OK, &resp))
}

async fn put_config(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<PutConfigRequest>,
) -> Result<Response, ApiError> {
    let sanitized =
        sanitize_draft_structure(&req.config)
            .map_err(|e| ApiError::bad_request(ApiMessage::Config(e)))?;
    let draft_json = serde_json::to_string(&sanitized).map_err(|_| ApiError::internal())?;

    let store = state.store.clone();
    let expected_version = req.version;

    let saved = task::spawn_blocking(move || {
        store
            .save_config_draft(expected_version, &draft_json)
            .map_err(|e| match e {
                StoreError::DraftConflict { current_version } => {
                    ApiError::conflict(ApiMessage::ConfigVersionConflict { current_version })
                }
                StoreError::InvalidInput(m) => ApiError::bad_request_store_input(m),
                _ => ApiError::internal(),
            })
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(json_no_store(
        StatusCode::OK,
        &ConfigDraftResponse {
            version: saved.version,
            config: sanitized,
        },
    ))
}

async fn preview_config(
    _auth: AdminAuth,
    AdminJson(req): AdminJson<PreviewConfigRequest>,
) -> Result<Response, ApiError> {
    let yaml = validate_and_compile(&req.config)
        .map_err(|e| ApiError::bad_request(ApiMessage::Config(e)))?;
    Ok(json_no_store(
        StatusCode::OK,
        &PreviewConfigResponse { yaml },
    ))
}

async fn publish_config(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<PublishConfigRequest>,
) -> Result<Response, ApiError> {
    if req.emails.is_empty() {
        return Err(ApiError::bad_request(ApiMessage::EmailsListEmpty));
    }

    let store = state.store.clone();
    let expected_version = req.version;
    let emails = req.emails;

    struct PublishedTarget {
        user_id: i64,
        email: String,
        revision: u64,
    }

    let (published, target_records) =
        task::spawn_blocking(move || -> Result<(usize, Vec<PublishedTarget>), ApiError> {
            let mut compile_err: Option<ConfigError> = None;
            let mut corrupt_err: Option<String> = None;
            let published = store
                .publish_saved_config(expected_version, &emails, |draft_json| {
                    let parsed: ManagedConfig = serde_json::from_str(draft_json).map_err(|e| {
                        let detail = e.to_string();
                        corrupt_err = Some(detail.clone());
                        StoreError::InvalidInput(format!("corrupt saved config: {detail}"))
                    })?;
                    validate_and_compile(&parsed).map_err(|e| {
                        let msg = e.to_string();
                        compile_err = Some(e);
                        StoreError::InvalidInput(msg)
                    })
                })
                .map_err(|e| match e {
                    StoreError::DraftConflict { current_version } => {
                        ApiError::conflict(ApiMessage::StaleConfigVersion { current_version })
                    }
                    StoreError::UserNotFound(m) => {
                        ApiError::not_found(ApiMessage::UserNotFound(m))
                    }
                    StoreError::InvalidInput(m) => {
                        if let Some(ce) = compile_err {
                            ApiError::bad_request(ApiMessage::Config(ce))
                        } else if let Some(detail) = corrupt_err {
                            ApiError::bad_request(ApiMessage::CorruptSavedConfig(detail))
                        } else {
                            ApiError::bad_request_store_input(m)
                        }
                    }
                    _ => ApiError::internal(),
                })?;

            let mut seen = HashSet::with_capacity(emails.len());
            let mut targets = Vec::with_capacity(published);
            for raw_email in &emails {
                if let Ok(norm) = normalize_email(raw_email) {
                    if seen.insert(norm.clone()) {
                        if let Ok(Some(profile)) = store.get_profile_by_email(&norm) {
                            targets.push(PublishedTarget {
                                user_id: profile.user_id,
                                email: profile.email,
                                revision: profile.revision,
                            });
                        }
                    }
                }
            }
            Ok((published, targets))
        })
        .await
        .map_err(|_| ApiError::internal())??;

    let mut targets = Vec::with_capacity(target_records.len());
    for target in target_records {
        state
            .realtime
            .notify_config_updated(target.user_id, target.revision);
        targets.push(PublishTargetDto {
            email: target.email,
            revision: target.revision,
        });
    }

    Ok(json_no_store(
        StatusCode::OK,
        &PublishConfigResponse { published, targets },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_keeps_new_bundle_external_and_hashes_legacy_inline_scripts() {
        let hashes = extract_inline_script_sha256_hashes(ADMIN_INDEX_HTML);
        assert!(hashes.is_empty(), "new admin bundle should not contain inline scripts");
        let csp = build_csp_for_html(ADMIN_INDEX_HTML);
        assert_eq!(csp.matches("unsafe-inline").count(), 0);
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));

        let legacy_hashes = extract_inline_script_sha256_hashes(ADMIN_LEGACY_INDEX_HTML);
        assert!(!legacy_hashes.is_empty());
        let legacy_csp = build_csp_for_html(ADMIN_LEGACY_INDEX_HTML);
        assert!(legacy_csp.contains("script-src 'self' 'sha256-"));
        assert!(legacy_csp.contains("style-src 'self' 'unsafe-inline'"));
    }

    #[test]
    fn embedded_admin_index_references_every_static_bundle() {
        assert!(ADMIN_INDEX_HTML.contains("/admin/assets/admin.js"));
        assert!(ADMIN_INDEX_HTML.contains("/admin/assets/admin.css"));
        assert!(!ADMIN_UI_JS.is_empty());
        assert!(!ADMIN_UI_CSS.is_empty());
    }
}
