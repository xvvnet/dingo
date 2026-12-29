use std::collections::HashSet;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request, State};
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
use uuid::Uuid;

use crate::api::{parse_bearer_token, validate_public_url, ApiError, AppState};
use crate::config_compiler::{
    sanitize_draft_structure, validate_and_compile, validate_and_compile_redacted, ConfigError,
    ManagedConfig,
};
use crate::crypto::hash_password;
use crate::i18n::ApiMessage;
use crate::realtime::LiveDeviceDto;
use crate::flow_detail::FlowDetail;
use crate::store::{
    normalize_email, now_ms, validate_device_id, ConnectionsQuery, DeviceInfo, StatsQuery,
    Store, StoreError,
};

mod diagnostics;

const MAX_ADMIN_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;
const DEFAULT_STATS_BUCKET_MS: i64 = 3_600_000;
const DEFAULT_CONNECTIONS_LIMIT: usize = 50;
const MAX_CONNECTIONS_LIMIT: usize = 500;
const NO_STORE_CACHE_CONTROL: &str = "no-store";
const IMMUTABLE_ASSET_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

pub struct EmbeddedAdminAsset {
    pub path: &'static str,
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

const ADMIN_INDEX_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/admin-dist/index.html"));
const ADMIN_ASSETS: &[EmbeddedAdminAsset] = include!(concat!(env!("OUT_DIR"), "/admin_assets.rs"));

const ADMIN_INDEX_CSP: &str = concat!(
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; ",
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
);

pub fn embedded_admin_index_html() -> &'static str {
    ADMIN_INDEX_HTML
}

pub fn embedded_admin_assets() -> &'static [EmbeddedAdminAsset] {
    ADMIN_ASSETS
}

fn lookup_embedded_admin_asset(rel_path: &str) -> Option<&'static EmbeddedAdminAsset> {
    ADMIN_ASSETS
        .binary_search_by_key(&rel_path, |asset| asset.path)
        .ok()
        .map(|idx| &ADMIN_ASSETS[idx])
}

pub(crate) struct AdminAuth;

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

pub(crate) struct AdminJson<T>(pub(crate) T);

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

pub(crate) struct AdminQuery<T>(pub(crate) T);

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
        .route("/diagnostics", post(diagnostics::post_diagnostics))
        .route("/users", get(list_users).post(create_user))
        .route("/users/update", post(update_user))
        .route("/devices", get(list_devices))
        .route("/devices/revoke", post(revoke_device))
        .route("/stats", get(get_stats))
        .route("/connections", get(get_connections))
        .route("/config", get(get_config).put(put_config))
        .route("/config/preview", post(preview_config))
        .route("/config/publish", post(publish_config))
        .merge(crate::runtime_logs::admin_routes())
        .layer(DefaultBodyLimit::max(MAX_ADMIN_BODY_BYTES));

    Router::new()
        .route("/admin", get(redirect_admin_root))
        .route("/admin/", get(serve_admin_index))
        .route("/admin/legacy", get(redirect_admin_root))
        .route("/admin/legacy/", get(redirect_admin_root))
        .route("/admin/{*path}", get(serve_admin_static_file))
        .nest("/admin/api", api_routes)
}

fn apply_base_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}

fn apply_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(NO_STORE_CACHE_CONTROL),
    );
    apply_base_security_headers(headers);
}

pub(crate) fn json_no_store<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn not_found_no_store() -> Response {
    let mut resp = StatusCode::NOT_FOUND.into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') {
        return false;
    }
    if rel.bytes().any(|b| b == b'\\' || b.is_ascii_control()) {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn build_asset_response(asset: &'static EmbeddedAdminAsset) -> Response {
    let mut resp = (StatusCode::OK, asset.bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    apply_base_security_headers(headers);
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static(IMMUTABLE_ASSET_CACHE_CONTROL),
    );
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
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ADMIN_INDEX_CSP),
    );
    apply_security_headers(headers);
    resp
}

async fn serve_admin_static_file(Path(path): Path<String>) -> Response {
    if !is_safe_rel_path(&path) || path == "api" || path.starts_with("api/") {
        return not_found_no_store();
    }
    match lookup_embedded_admin_asset(&path) {
        Some(asset) => build_asset_response(asset),
        None => not_found_no_store(),
    }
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
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    unconfirmed: bool,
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
    route_key: Option<String>,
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
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    app_protocol: Option<String>,
    #[serde(default)]
    proxy_protocol: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    port: Option<usize>,
    #[serde(default)]
    connection_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_usize")]
    offset: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionItemDto {
    /// Unique per `(email, deviceId)`.
    id: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<FlowDetail>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsResponse {
    total: u64,
    connections: Vec<ConnectionItemDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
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
    #[serde(default)]
    mask_secrets: bool,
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
    let devices = task::spawn_blocking(move || {
        let mut devices = realtime.build_live_snapshot(&store)?;
        drop_recorded_flows(&store, &mut devices)?;
        Ok::<_, StoreError>(devices)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|_| ApiError::internal())?;

    Ok(json_no_store(StatusCode::OK, &LiveResponse { devices }))
}

/// History is final: a live snapshot can lag behind the upload of the same connection's ended
/// sample, so such a flow is no longer live. Decided here because the admin UI holds one page.
fn drop_recorded_flows(store: &Store, devices: &mut [LiveDeviceDto]) -> Result<(), StoreError> {
    // Samples are stored under canonical UUIDs; a flow with any other id cannot have one.
    let canonical = |id: &str| {
        Uuid::parse_str(id)
            .ok()
            .map(|id| id.hyphenated().to_string())
    };
    let mut keys = Vec::new();
    let mut positions = Vec::new();
    for (d, device) in devices.iter().enumerate() {
        for (f, flow) in device.flows.iter().enumerate() {
            if let Some(id) = canonical(&flow.id) {
                keys.push((device.email.as_str(), device.device_id.as_str(), id));
                positions.push((d, f));
            }
        }
    }
    let recorded: HashSet<(usize, usize)> = store
        .recorded_connections(&keys)?
        .into_iter()
        .map(|k| positions[k])
        .collect();
    for (d, device) in devices.iter_mut().enumerate() {
        let mut f = 0;
        device.flows.retain(|_| {
            f += 1;
            !recorded.contains(&(d, f - 1))
        });
    }
    Ok(())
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
                unconfirmed: r.unconfirmed,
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
    let route_key = clean_filter_str(params.route_key);
    let rule = clean_filter_str(params.rule);
    let policy = clean_filter_str(params.policy);
    let outbound = clean_filter_str(params.outbound);
    let network = clean_filter_str(params.network);
    let status = clean_filter_str(params.status);
    let stage = clean_filter_str(params.stage);
    let reason = clean_filter_str(params.reason);
    let app_protocol = clean_filter_str(params.app_protocol);
    let proxy_protocol = clean_filter_str(params.proxy_protocol);
    let connection_id = clean_filter_str(params.connection_id);
    // Out-of-range values become 0, which the store rejects.
    let port = params.port.map(|p| u16::try_from(p).unwrap_or(0));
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
        route_key,
        rule,
        policy,
        outbound,
        network,
        status,
        stage,
        reason,
        app_protocol,
        proxy_protocol,
        port,
        connection_id,
        limit,
        offset,
        cursor: clean_opt_str(params.cursor),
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
        next_cursor: page.next_cursor,
        connections: page
            .connections
            .into_iter()
            .map(|c| ConnectionItemDto {
                id: c.sample_id,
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
                detail: c.detail,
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
    let compiled = if req.mask_secrets {
        validate_and_compile_redacted(&req.config)
    } else {
        validate_and_compile(&req.config)
    };
    let yaml = compiled.map_err(|e| ApiError::bad_request(ApiMessage::Config(e)))?;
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
    fn csp_keeps_vite_bundle_strict_without_unsafe_inline() {
        assert!(!ADMIN_INDEX_HTML.contains("<style"));
        for script in ADMIN_INDEX_HTML.split("<script").skip(1) {
            assert!(script
                .split('>')
                .next()
                .unwrap()
                .contains(" src=\"/admin/assets/"));
        }
        let csp = ADMIN_INDEX_CSP;
        assert_eq!(csp.matches("unsafe-inline").count(), 0);
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn embedded_admin_assets_are_sorted_non_empty_and_lookupable() {
        assert!(!ADMIN_INDEX_HTML.is_empty());
        assert!(
            ADMIN_ASSETS.iter().any(|a| a.path.starts_with("assets/")),
            "embedded admin assets must include at least one file under assets/"
        );
        for window in ADMIN_ASSETS.windows(2) {
            assert!(
                window[0].path < window[1].path,
                "ADMIN_ASSETS must stay strictly sorted for binary_search"
            );
        }
        for asset in ADMIN_ASSETS {
            assert!(
                !asset.bytes.is_empty(),
                "asset {} must not be empty",
                asset.path
            );
            assert!(
                lookup_embedded_admin_asset(asset.path).is_some(),
                "lookup must find embedded asset {}",
                asset.path
            );
        }
        assert!(lookup_embedded_admin_asset("editor.js").is_none());
        assert!(lookup_embedded_admin_asset("../index.html").is_none());
    }

    #[test]
    fn safe_rel_path_rejects_traversal_and_malformed_segments() {
        assert!(is_safe_rel_path("index-AbC12345.js"));
        assert!(is_safe_rel_path("chunks/nested/vendor-9f8e7d6c.js"));
        assert!(!is_safe_rel_path(""));
        assert!(!is_safe_rel_path("/index.js"));
        assert!(!is_safe_rel_path("chunks/"));
        assert!(!is_safe_rel_path("chunks//file.js"));
        assert!(!is_safe_rel_path("../secret"));
        assert!(!is_safe_rel_path("chunks/../secret"));
        assert!(!is_safe_rel_path("./file.js"));
        assert!(!is_safe_rel_path("chunks\\file.js"));
    }

    #[test]
    fn build_asset_response_applies_mime_cache_and_security_headers() {
        static IMMUTABLE_CHUNK: EmbeddedAdminAsset = EmbeddedAdminAsset {
            path: "assets/chunks/lazy-Ab12Cd34.js",
            content_type: "application/javascript; charset=utf-8",
            bytes: b"export const ok = true;\n",
        };
        let resp = build_asset_response(&IMMUTABLE_CHUNK);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            IMMUTABLE_ASSET_CACHE_CONTROL
        );
        assert_eq!(
            resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(resp.headers().get(REFERRER_POLICY).unwrap(), "no-referrer");
    }
}
