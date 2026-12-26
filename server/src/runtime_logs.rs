//! Structured client fault logs: the upload allowlist, temporary per-device debug windows and
//! the admin endpoints. The client side is `dingo-core`'s `runtime_log` module.
//!
//! Only allowlisted identifiers, a UUID `connectionId`, a timestamp and a count are kept.
//! Anything else a client sends is dropped, so raw errors and payloads are never stored.
//!
//! Failed or timed-out connections are not uploaded as logs: the store derives them from the
//! samples received on `/v1/diagnostics`, with codes clients cannot send.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task;
use tokio::time::Instant;
use uuid::Uuid;

use crate::admin::{json_no_store, AdminAuth, AdminJson, AdminQuery};
use crate::api::{ApiError, AppState};
use crate::i18n::ApiMessage;
use crate::realtime::{FAILURE_REASONS, FAILURE_RESOURCES};
use crate::store::{
    normalize_email, now_ms, validate_device_id, RuntimeLogInput, RuntimeLogQuery, StoreError,
    RUNTIME_LOG_RETENTION_MS,
};

pub const DEBUG_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Debug entries buffered just before the window closed may still arrive this late.
const DEBUG_UPLOAD_GRACE: Duration = Duration::from_secs(60);
const MAX_CLOCK_SKEW_AHEAD_MS: i64 = 5 * 60 * 1000;
const MAX_ENTRY_COUNT: u64 = 10_000;
/// Entries read from one message, and accepted per connection per minute.
const MAX_BATCH: usize = 32;
const MAX_ENTRIES_PER_MINUTE: usize = 240;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 500;

const LEVELS: &[&str] = &["debug", "warn", "error"];

const EVENTS: &[(&str, &[&str])] = &[
    (
        "connection",
        &[
            "control_connected",
            "control_connect_failed",
            "control_connection_lost",
            "control_heartbeat_timeout",
        ],
    ),
    (
        "config",
        &[
            "applied",
            "fetch_failed",
            "verify_failed",
            "apply_failed",
            "store_failed",
        ],
    ),
    ("network", &["request_failed"]),
    (
        "tunnel",
        &[
            "runtime_error",
            "start_failed",
            "config_expired",
            "state_connecting",
            "state_connected",
            "state_disconnecting",
            "state_disconnected",
        ],
    ),
];

fn pick(value: Option<&Value>, allowed: &[&'static str]) -> Option<&'static str> {
    let text = value?.as_str()?;
    allowed.iter().copied().find(|a| *a == text)
}

fn sanitize_entry(raw: &Value, now: i64, allow_debug: bool) -> Option<RuntimeLogInput> {
    let level = pick(raw.get("level"), LEVELS)?;
    if level == "debug" && !allow_debug {
        return None;
    }
    let module = raw.get("module")?.as_str()?;
    let (module, codes) = EVENTS.iter().find(|(m, _)| *m == module)?;
    let code = pick(raw.get("code"), codes)?;
    let at = raw.get("at")?.as_i64()?;
    if at < now.saturating_sub(RUNTIME_LOG_RETENTION_MS) {
        return None;
    }
    let connection_id = raw
        .get("connectionId")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 36)
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(|id| id.hyphenated().to_string());
    let count = raw
        .get("count")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .clamp(1, MAX_ENTRY_COUNT);
    Some(RuntimeLogInput {
        at_ms: if at > now.saturating_add(MAX_CLOCK_SKEW_AHEAD_MS) {
            now
        } else {
            at
        },
        level,
        module,
        code,
        connection_id,
        reason: pick(raw.get("reason"), FAILURE_REASONS),
        resource: pick(raw.get("resource"), FAILURE_RESOURCES),
        count: count as u32,
    })
}

/// Per-WebSocket upload budget.
#[derive(Debug, Default)]
pub(crate) struct UploadBudget {
    window_start: Option<Instant>,
    used: usize,
}

impl UploadBudget {
    pub(crate) fn sanitize(&mut self, raw: &[Value], allow_debug: bool) -> Vec<RuntimeLogInput> {
        let now = Instant::now();
        if self
            .window_start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(60))
        {
            self.window_start = Some(now);
            self.used = 0;
        }
        let take = raw
            .len()
            .min(MAX_BATCH)
            .min(MAX_ENTRIES_PER_MINUTE - self.used);
        self.used += take;
        let now_ms = now_ms();
        raw[..take]
            .iter()
            .filter_map(|entry| sanitize_entry(entry, now_ms, allow_debug))
            .collect()
    }
}

/// Debug deadlines by `(user_id, device_id)`. Held in memory: a server restart ends debug.
#[derive(Debug, Default)]
pub(crate) struct DebugWindows(Mutex<HashMap<(i64, String), Instant>>);

impl DebugWindows {
    pub(crate) fn set(&self, user_id: i64, device_id: &str, enabled: bool) {
        let Ok(mut windows) = self.0.lock() else {
            return;
        };
        let now = Instant::now();
        windows.retain(|_, until| now < *until + DEBUG_UPLOAD_GRACE);
        let key = (user_id, device_id.to_owned());
        if enabled {
            windows.insert(key, now + DEBUG_WINDOW);
        } else {
            windows.remove(&key);
        }
    }

    fn until(&self, user_id: i64, device_id: &str) -> Option<Instant> {
        self.0
            .lock()
            .ok()?
            .get(&(user_id, device_id.to_owned()))
            .copied()
    }

    pub(crate) fn remaining_ms(&self, user_id: i64, device_id: &str) -> u64 {
        self.until(user_id, device_id).map_or(0, |until| {
            until.saturating_duration_since(Instant::now()).as_millis() as u64
        })
    }

    pub(crate) fn accepts_debug(&self, user_id: i64, device_id: &str) -> bool {
        self.until(user_id, device_id)
            .is_some_and(|until| Instant::now() < until + DEBUG_UPLOAD_GRACE)
    }
}

pub(crate) fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/logs", get(list_logs))
        .route("/logs/debug", post(set_debug))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogsParams {
    email: Option<String>,
    device_id: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    level: Option<String>,
    module: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LogDto {
    email: String,
    device_id: String,
    at: i64,
    level: String,
    module: String,
    code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_revision: Option<i64>,
}

#[derive(Debug, Serialize)]
struct LogsResponse {
    total: u64,
    logs: Vec<LogDto>,
}

fn present(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

async fn list_logs(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminQuery(params): AdminQuery<LogsParams>,
) -> Result<Response, ApiError> {
    if params.from.is_some_and(|v| v < 0) {
        return Err(ApiError::bad_request(ApiMessage::FromMustBeNonNegative));
    }
    if params.to.is_some_and(|v| v < 0) {
        return Err(ApiError::bad_request(ApiMessage::ToMustBeNonNegative));
    }
    if matches!((params.from, params.to), (Some(f), Some(t)) if f > t) {
        return Err(ApiError::bad_request(ApiMessage::FromMustBeLeTo));
    }
    let email = present(params.email)
        .map(|e| normalize_email(&e).map_err(ApiError::bad_request_store_err))
        .transpose()?;
    let device_id = present(params.device_id);
    if let Some(ref id) = device_id {
        validate_device_id(id).map_err(ApiError::bad_request_store_err)?;
    }
    let level = present(params.level);
    if level.as_deref().is_some_and(|l| !LEVELS.contains(&l)) {
        return Err(ApiError::bad_request(ApiMessage::QueryInvalid(
            "level".into(),
        )));
    }
    let module = present(params.module);
    if module
        .as_deref()
        .is_some_and(|m| !EVENTS.iter().any(|(name, _)| *name == m))
    {
        return Err(ApiError::bad_request(ApiMessage::QueryInvalid(
            "module".into(),
        )));
    }
    let limit = match params.limit {
        Some(0) => return Err(ApiError::bad_request(ApiMessage::LimitMustBeAtLeastOne)),
        Some(n) => n.min(MAX_LIMIT),
        None => DEFAULT_LIMIT,
    };
    let query = RuntimeLogQuery {
        email,
        device_id,
        from_ms: params.from,
        to_ms: params.to,
        level,
        module,
        limit,
        offset: params.offset.unwrap_or(0),
    };

    let store = state.store.clone();
    let (total, rows) = task::spawn_blocking(move || store.list_runtime_logs(&query, now_ms()))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())?;

    let logs = rows
        .into_iter()
        .map(|r| LogDto {
            email: r.email,
            device_id: r.device_id,
            at: r.at_ms,
            level: r.level,
            module: r.module,
            code: r.code,
            connection_id: r.connection_id,
            reason: r.reason,
            resource: r.resource,
            count: r.count,
            stage: r.stage,
            config_revision: r.config_revision,
        })
        .collect();
    Ok(json_no_store(StatusCode::OK, &LogsResponse { total, logs }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DebugRequest {
    email: String,
    device_id: String,
    enabled: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DebugResponse {
    email: String,
    device_id: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    /// The device is connected now and understands debug; otherwise it applies on connect.
    delivered: bool,
}

async fn set_debug(
    State(state): State<AppState>,
    _auth: AdminAuth,
    AdminJson(req): AdminJson<DebugRequest>,
) -> Result<Response, ApiError> {
    let email = normalize_email(&req.email).map_err(ApiError::bad_request_store_err)?;
    validate_device_id(&req.device_id).map_err(ApiError::bad_request_store_err)?;

    let store = state.store.clone();
    let lookup_email = email.clone();
    let device_id = req.device_id.clone();
    let user_id = task::spawn_blocking(move || -> Result<Option<i64>, StoreError> {
        let Some(user) = store.get_user_by_email(&lookup_email)? else {
            return Ok(None);
        };
        let known = store
            .list_devices(Some(&lookup_email), false)?
            .iter()
            .any(|d| d.device_id == device_id);
        Ok(known.then_some(user.id))
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|_| ApiError::internal())?
    .ok_or_else(|| ApiError::not_found(ApiMessage::DeviceNotFound))?;

    let delivered = state
        .realtime
        .set_log_debug(user_id, &req.device_id, req.enabled);
    let expires_at = req
        .enabled
        .then(|| now_ms().saturating_add(DEBUG_WINDOW.as_millis() as i64));
    Ok(json_no_store(
        StatusCode::OK,
        &DebugResponse {
            email,
            device_id: req.device_id,
            enabled: req.enabled,
            expires_at,
            delivered,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_allowlisted_values_survive() {
        let now = 10_000_000_000;
        let entry = sanitize_entry(
            &json!({
                "at": now + 3_600_000, "level": "warn", "module": "network",
                "code": "request_failed", "reason": "password=hunter2",
                "resource": "config", "connectionId": "token-abc",
                "message": "raw error", "count": u64::MAX,
            }),
            now,
            false,
        )
        .unwrap();
        assert_eq!(entry.at_ms, now);
        assert_eq!(entry.reason, None);
        assert_eq!(entry.resource, Some("config"));
        assert_eq!(entry.connection_id, None);
        assert_eq!(entry.count, MAX_ENTRY_COUNT as u32);

        let base = json!({"at": now, "level": "error", "module": "config", "code": "apply_failed"});
        assert!(sanitize_entry(&base, now, false).is_some());
        for (key, bad) in [
            ("level", json!("info")),
            ("level", json!("debug")),
            ("module", json!("system")),
            ("code", json!("request_failed")),
            ("at", json!(now - RUNTIME_LOG_RETENTION_MS - 1)),
        ] {
            let mut raw = base.clone();
            raw[key] = bad;
            assert_eq!(sanitize_entry(&raw, now, false), None, "{raw}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn debug_window_ends_itself_and_budget_is_bounded() {
        let windows = DebugWindows::default();
        windows.set(1, "d", true);
        assert_eq!(windows.remaining_ms(1, "d"), 600_000);
        assert_eq!(windows.remaining_ms(2, "d"), 0);
        tokio::time::advance(DEBUG_WINDOW).await;
        assert_eq!(windows.remaining_ms(1, "d"), 0);
        assert!(windows.accepts_debug(1, "d"));
        tokio::time::advance(DEBUG_UPLOAD_GRACE).await;
        assert!(!windows.accepts_debug(1, "d"));

        let entry =
            json!({"at": now_ms(), "level": "error", "module": "config", "code": "apply_failed"});
        let batch = vec![entry; 100];
        let mut budget = UploadBudget::default();
        let accepted: usize = (0..20).map(|_| budget.sanitize(&batch, false).len()).sum();
        assert_eq!(accepted, MAX_ENTRIES_PER_MINUTE);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(budget.sanitize(&batch, false).len(), MAX_BATCH);
    }
}
