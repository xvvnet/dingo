//! `POST /admin/api/diagnostics`: run one fixed diagnostic on one online device and wait for it.

use std::collections::HashSet;

use axum::extract::State;
use axum::http::header::{ACCEPT_LANGUAGE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use tokio::task;
use tokio::time;

use super::{json_no_store, AdminAuth, AdminJson};
use crate::api::{ApiError, AppState};
use crate::i18n::Locale;
use crate::realtime::probe::{DeviceError, ProbeKind, ProbeOutcome, ProbeRefusal, ProbeRow};
use crate::store::{validate_device_id, Store, StoreError};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DiagnosticsRequest {
    email: String,
    device_id: String,
    kind: ProbeKind,
    #[serde(default)]
    node: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticsResponse {
    /// Which sign-in of the device answered; grows with each new one. Not a credential.
    session_generation: i64,
    id: String,
    results: Vec<ProbeRow>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticsError {
    error: &'static str,
    code: &'static str,
    /// The sign-in the refused or failed diagnostic was addressed to, when still the current one.
    #[serde(skip_serializing_if = "Option::is_none")]
    session_generation: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
enum Failure {
    InvalidRequest,
    UnknownNode,
    DeviceNotFound,
    NoConfig,
    Offline,
    Unsupported,
    Inactive,
    Revision,
    Busy,
    SessionChanged,
    RateLimited(u64),
    ServerBusy,
    Timeout,
    Failed,
    Internal,
}

impl Failure {
    fn describe(self) -> (StatusCode, &'static str, &'static str, &'static str) {
        use StatusCode as S;
        match self {
            Self::InvalidRequest => (
                S::BAD_REQUEST,
                "invalid_request",
                "Invalid device, or 'node' does not match 'kind'",
                "设备无效，或 'node' 与 'kind' 不匹配",
            ),
            Self::UnknownNode => (
                S::BAD_REQUEST,
                "unknown_node",
                "The node is not in the published configuration",
                "已发布的配置中没有该节点",
            ),
            Self::DeviceNotFound => (
                S::NOT_FOUND,
                "device_not_found",
                "No active session for this user and device",
                "该用户和设备没有有效会话",
            ),
            Self::NoConfig => (
                S::CONFLICT,
                "no_config",
                "No configuration is published for this user",
                "该用户尚无已发布的配置",
            ),
            Self::Offline => (
                S::CONFLICT,
                "device_offline",
                "The device is offline",
                "设备离线",
            ),
            Self::Unsupported => (
                S::UNPROCESSABLE_ENTITY,
                "unsupported_client",
                "This app version does not support diagnostics",
                "该应用版本不支持诊断",
            ),
            Self::Inactive => (
                S::CONFLICT,
                "tunnel_inactive",
                "The device is not connected",
                "设备未连接",
            ),
            Self::Revision => (
                S::CONFLICT,
                "revision_mismatch",
                "The device is not running the published configuration",
                "设备未运行当前发布的配置",
            ),
            Self::Busy => (
                S::CONFLICT,
                "probe_busy",
                "The device is already running a diagnostic",
                "设备正在执行另一项诊断",
            ),
            Self::SessionChanged => (
                S::CONFLICT,
                "session_changed",
                "The device session changed during the diagnostic",
                "诊断期间设备会话已变化",
            ),
            Self::RateLimited(_) => (
                S::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many diagnostics for this device",
                "该设备的诊断请求过于频繁",
            ),
            Self::ServerBusy => (
                S::SERVICE_UNAVAILABLE,
                "server_busy",
                "The server is busy",
                "服务器繁忙",
            ),
            Self::Timeout => (
                S::GATEWAY_TIMEOUT,
                "probe_timeout",
                "The device did not answer in time",
                "设备未在限定时间内响应",
            ),
            Self::Failed => (
                S::BAD_GATEWAY,
                "probe_failed",
                "The device could not run the diagnostic",
                "设备无法执行诊断",
            ),
            Self::Internal => (
                S::INTERNAL_SERVER_ERROR,
                "internal",
                "Internal server error",
                "服务器内部错误",
            ),
        }
    }

    fn response(self, headers: &HeaderMap, session_id: Option<i64>) -> Response {
        let (status, code, en, zh) = self.describe();
        let locale = headers
            .get(ACCEPT_LANGUAGE)
            .map_or(Locale::En, |_| Locale::from_headers(headers));
        let error = match locale {
            Locale::En => en,
            Locale::Zh => zh,
        };
        let session_generation = session_id.filter(|_| !matches!(self, Self::SessionChanged));
        let body = DiagnosticsError {
            error,
            code,
            session_generation,
        };
        let mut response = json_no_store(status, &body);
        if let Self::RateLimited(secs) = self {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(secs.max(1)));
        }
        response
    }
}

impl From<ProbeRefusal> for Failure {
    fn from(refusal: ProbeRefusal) -> Self {
        match refusal {
            ProbeRefusal::Offline => Self::Offline,
            ProbeRefusal::Unsupported => Self::Unsupported,
            ProbeRefusal::Inactive => Self::Inactive,
            ProbeRefusal::Revision => Self::Revision,
            ProbeRefusal::Busy => Self::Busy,
            ProbeRefusal::ServerBusy => Self::ServerBusy,
            ProbeRefusal::RateLimited(secs) => Self::RateLimited(secs),
        }
    }
}

impl From<DeviceError> for Failure {
    fn from(error: DeviceError) -> Self {
        match error {
            DeviceError::Unsupported => Self::Unsupported,
            DeviceError::Busy => Self::Busy,
            DeviceError::Timeout => Self::Timeout,
            DeviceError::Revision => Self::Revision,
            DeviceError::Inactive => Self::Inactive,
            DeviceError::UnknownNode => Self::UnknownNode,
            DeviceError::Failed => Self::Failed,
        }
    }
}

/// The session and published configuration a probe is addressed to.
struct Target {
    user_id: i64,
    session_id: i64,
    revision: u64,
    yaml: String,
}

fn resolve_target(store: &Store, email: &str, device_id: &str) -> Result<Target, Failure> {
    let store_error = |e| match e {
        StoreError::InvalidInput(_) => Failure::InvalidRequest,
        _ => Failure::Internal,
    };
    let user = store
        .get_user_by_email(email)
        .map_err(store_error)?
        .filter(|u| !u.disabled)
        .ok_or(Failure::DeviceNotFound)?;
    let session_id = store
        .list_devices(Some(email), false)
        .map_err(store_error)?
        .into_iter()
        .filter(|s| s.device_id == device_id && s.revoked_at_ms.is_none())
        .map(|s| s.session_id)
        .max()
        .ok_or(Failure::DeviceNotFound)?;
    let profile = store
        .get_profile_by_user_id(user.id)
        .map_err(store_error)?
        .ok_or(Failure::NoConfig)?;
    Ok(Target {
        user_id: user.id,
        session_id,
        revision: profile.revision,
        yaml: profile.yaml,
    })
}

#[derive(Deserialize)]
struct PublishedProxies {
    #[serde(default)]
    proxies: Vec<PublishedProxy>,
}

#[derive(Deserialize)]
struct PublishedProxy {
    name: String,
}

fn published_nodes(yaml: &str) -> HashSet<String> {
    serde_yaml_ng::from_str::<PublishedProxies>(yaml)
        .map(|c| c.proxies.into_iter().map(|p| p.name).collect())
        .unwrap_or_default()
}

async fn target(state: &AppState, email: &str, device_id: &str) -> Result<Target, Failure> {
    let store = state.store.clone();
    let (email, device_id) = (email.to_owned(), device_id.to_owned());
    task::spawn_blocking(move || resolve_target(&store, &email, &device_id))
        .await
        .map_err(|_| Failure::Internal)?
}

/// `session_id` is filled once the request is addressed to a sign-in.
async fn run(
    state: &AppState,
    req: DiagnosticsRequest,
    session_id: &mut Option<i64>,
) -> Result<DiagnosticsResponse, Failure> {
    if validate_device_id(&req.device_id).is_err()
        || req.node.is_some() != (req.kind == ProbeKind::Node)
    {
        return Err(Failure::InvalidRequest);
    }
    let before = target(state, &req.email, &req.device_id).await?;
    *session_id = Some(before.session_id);
    if req
        .node
        .as_deref()
        .is_some_and(|node| !published_nodes(&before.yaml).contains(node))
    {
        return Err(Failure::UnknownNode);
    }

    let (ticket, reply) = state.realtime.begin_probe(
        before.user_id,
        &req.device_id,
        before.session_id,
        before.revision,
        req.kind,
        req.node.clone(),
    )?;
    let timeout = state
        .realtime
        .config()
        .probe_timeout
        .unwrap_or_else(|| req.kind.timeout());
    let outcome = time::timeout(timeout, reply)
        .await
        .map_err(|_| Failure::Timeout)?
        // The connection that held the probe is gone.
        .map_err(|_| Failure::SessionChanged)?;
    let results = match outcome {
        ProbeOutcome::Results(results) => results,
        ProbeOutcome::Device(error) => return Err(error.into()),
        ProbeOutcome::ConfigChanged => return Err(Failure::Revision),
    };

    // Changes made by the CLI reach the hub only on its next poll.
    let after = target(state, &req.email, &req.device_id)
        .await
        .map_err(|_| Failure::SessionChanged)?;
    if (after.user_id, after.session_id) != (before.user_id, before.session_id) {
        return Err(Failure::SessionChanged);
    }
    if after.revision != before.revision {
        return Err(Failure::Revision);
    }
    Ok(DiagnosticsResponse {
        session_generation: before.session_id,
        id: ticket.id.clone(),
        results,
    })
}

pub(super) async fn post_diagnostics(
    State(state): State<AppState>,
    _auth: AdminAuth,
    headers: HeaderMap,
    AdminJson(req): AdminJson<DiagnosticsRequest>,
) -> Result<Response, ApiError> {
    let mut session_id = None;
    Ok(match run(&state, req, &mut session_id).await {
        Ok(body) => json_no_store(StatusCode::OK, &body),
        Err(failure) => failure.response(&headers, session_id),
    })
}
