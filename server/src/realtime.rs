//! Authenticated WebSocket control-plane hub and live device telemetry state.
//!
//! Security and resource invariants:
//! - Connections are strictly bound to their authenticated `(session_id, user_id, email, device_id)`.
//! - Events (`config.updated`, `session.revoked`) are delivered only to matching authenticated sessions.
//! - Out-of-process CLI changes (revocation, user disable, profile revision bump) are reconciled
//!   via an inexpensive periodic per-connection DB check (`<= 3s` default).
//! - Inbound messages are bounded (`<= 192 KiB`, `<= 128` active flows per snapshot), strictly
//!   allowlisted, and sanitized so raw IPs, URLs, credentials, error text, or arbitrary commands
//!   are never accepted or forwarded to the admin UI.
//! - Structured client fault logs are filtered and stored by [`crate::runtime_logs`].

pub mod probe;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use futures_util::{Sink, SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task;
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::flow_detail::FlowDetail;
use crate::runtime_logs::{DebugWindows, UploadBudget};
use crate::store::{
    now_ms, sanitize_device_info, sanitize_diagnostic_domain, sanitize_diagnostic_label,
    sanitize_diagnostic_route,     sanitize_diagnostic_network, sanitize_diagnostic_status, AuthenticatedSession, DeviceInfo,
    DeviceInfoWriteOutcome, Store, StoreError, MAX_DIAGNOSTIC_LABEL_CHARS,
};

pub const MAX_WS_MESSAGE_BYTES: usize = 192 * 1024;
pub const MAX_LIVE_FLOWS: usize = 128;
pub const DEFAULT_MAX_WS_CONNECTIONS: usize = 1024;
pub const DEFAULT_WATCH_TTL: Duration = Duration::from_secs(10);
pub const DEFAULT_DB_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(20);
pub const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const OUTBOUND_CHANNEL_CAPACITY: usize = 32;
const MAX_INVALID_CLIENT_MESSAGES: usize = 16;
const WS_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct RealtimeConfig {
    pub watch_ttl: Duration,
    pub db_poll_interval: Duration,
    pub ping_interval: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    /// Test override of how long an admin probe waits; `None` uses the per-kind limit.
    pub probe_timeout: Option<Duration>,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            watch_ttl: DEFAULT_WATCH_TTL,
            db_poll_interval: DEFAULT_DB_POLL_INTERVAL,
            ping_interval: DEFAULT_WS_PING_INTERVAL,
            idle_timeout: DEFAULT_WS_IDLE_TIMEOUT,
            max_connections: DEFAULT_MAX_WS_CONNECTIONS,
            probe_timeout: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum ServerEvent {
    #[serde(rename = "config.updated")]
    ConfigUpdated { revision: u64 },
    #[serde(rename = "session.revoked")]
    SessionRevoked,
    #[serde(rename = "watch")]
    Watch { enabled: bool },
    /// Only sent to clients whose heartbeat declared `logs`, so older clients never see it.
    #[serde(rename = "logs.config")]
    LogsConfig {
        #[serde(rename = "debugMs")]
        debug_ms: u64,
    },
    #[serde(rename = "probe")]
    Probe(probe::ProbeCommand),
}

fn default_flow_count() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveFlowInput {
    id: String,
    #[serde(default)]
    started_at: u64,
    #[serde(default)]
    ended_at: u64,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    uploaded: u64,
    #[serde(default)]
    downloaded: u64,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    outbound: String,
    /// Untyped so a malformed chain never rejects the snapshot.
    #[serde(default)]
    route: serde_json::Value,
    #[serde(default = "default_flow_count")]
    count: u64,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    latency_ms: Option<u64>,
    /// Untyped so an unrecognised value never rejects the snapshot.
    #[serde(default)]
    detail: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum ClientEvent {
    #[serde(rename = "heartbeat")]
    Heartbeat {
        revision: u64,
        state: String,
        #[serde(default)]
        uploaded: u64,
        #[serde(default)]
        downloaded: u64,
        #[serde(default, rename = "activeTcp")]
        active_tcp: u64,
        #[serde(default, rename = "deviceInfo")]
        device_info: Option<serde_json::Value>,
        #[serde(default)]
        logs: serde_json::Value,
        // Untyped so an unexpected value never rejects the heartbeat.
        #[serde(default)]
        capabilities: serde_json::Value,
    },
    #[serde(rename = "logs")]
    Logs {
        #[serde(default)]
        entries: Vec<serde_json::Value>,
    },
    #[serde(rename = "probe.result")]
    ProbeResult {
        id: String,
        #[serde(default)]
        results: Vec<serde_json::Value>,
        #[serde(default)]
        error: Option<String>,
    },
    #[serde(rename = "connections")]
    Connections {
        #[serde(default)]
        flows: Vec<LiveFlowInput>,
        #[serde(default)]
        partial: bool,
    },
    #[serde(rename = "config.applied")]
    ConfigApplied { revision: u64 },
    #[serde(rename = "config.failed")]
    ConfigFailed {
        revision: u64,
        // Untyped so a missing (older client) or unrecognised value never rejects the report.
        #[serde(default)]
        resource: serde_json::Value,
        #[serde(default)]
        stage: serde_json::Value,
        #[serde(default)]
        reason: serde_json::Value,
    },
}

/// Allowlisted `config.failed` diagnostics; client text outside these sets is discarded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFailureDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub(crate) const FAILURE_RESOURCES: &[&str] = &["config", "ruleProvider", "proxyProvider", "geoData"];
const FAILURE_STAGES: &[&str] = &["fetch", "verify", "apply", "store"];
pub(crate) const FAILURE_REASONS: &[&str] = &[
    "network",
    "timeout",
    "tls",
    "server",
    "invalid",
    "signature",
    "expired",
    "outdated",
    "device",
    "tooLarge",
    "permission",
    "unsupported",
    "fileMissing",
    "unknown",
];

impl ConfigFailureDto {
    fn sanitize(
        resource: &serde_json::Value,
        stage: &serde_json::Value,
        reason: &serde_json::Value,
    ) -> Option<Self> {
        let pick = |value: &serde_json::Value, allowed: &[&str]| {
            value
                .as_str()
                .filter(|text| allowed.contains(text))
                .map(str::to_owned)
        };
        let dto = Self {
            resource: pick(resource, FAILURE_RESOURCES),
            stage: pick(stage, FAILURE_STAGES),
            reason: pick(reason, FAILURE_REASONS),
        };
        (dto != Self::default()).then_some(dto)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveFlowRow {
    pub id: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub domain: String,
    pub uploaded: u64,
    pub downloaded: u64,
    pub rule: String,
    pub policy: String,
    pub outbound: String,
    /// Proxy chain, leaf first; empty (omitted) for clients that do not report one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<String>,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<FlowDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveDeviceDto {
    pub email: String,
    pub device_id: String,
    pub online: bool,
    pub last_seen_at: i64,
    pub revision: u64,
    pub target_revision: u64,
    pub state: String,
    pub apply_status: String,
    /// Present only while `apply_status` is `failed` and the client described the failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ConfigFailureDto>,
    pub uploaded: u64,
    pub downloaded: u64,
    pub active_tcp: u64,
    pub partial: bool,
    pub flows: Vec<LiveFlowRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DeviceKey {
    user_id: i64,
    device_id: String,
}

#[derive(Debug)]
enum HubCommand {
    Send(ServerEvent),
    RevokeAndClose,
    ReplacedClose,
}

struct ActiveConnection {
    conn_id: u64,
    session_id: i64,
    user_id: i64,
    tx: mpsc::Sender<HubCommand>,
    /// Whether this client declared that it uploads logs.
    logs: bool,
    /// A debug change could not be queued to it.
    logs_stale: bool,
    /// Set by this connection's own heartbeats.
    probe_capable: bool,
    probe: Option<probe::PendingProbe>,
}

struct RegisteredConnection {
    conn_id: u64,
    cmd_rx: mpsc::Receiver<HubCommand>,
    prev_confirmed_rev: Option<u64>,
    last_device_info: Option<DeviceInfo>,
    watch_active: bool,
}

#[derive(Debug, Clone)]
struct DeviceRuntime {
    session_id: i64,
    last_seen_at_ms: i64,
    revision: u64,
    failed_revision: Option<u64>,
    /// Describes `failed_revision`; only meaningful while that is set.
    failure: Option<ConfigFailureDto>,
    state: &'static str,
    uploaded: u64,
    downloaded: u64,
    active_tcp: u64,
    partial: bool,
    flows: Vec<LiveFlowRow>,
    last_device_info: Option<DeviceInfo>,
}

struct HubInner {
    active: HashMap<DeviceKey, ActiveConnection>,
    devices: HashMap<DeviceKey, DeviceRuntime>,
    watch_enabled: bool,
    watch_until: Option<Instant>,
    /// Last accepted probe per device; `true` keys time downloads.
    probe_history: HashMap<(DeviceKey, bool), Instant>,
}

pub struct RealtimeHub {
    config: RealtimeConfig,
    next_conn_id: AtomicU64,
    inner: Mutex<HubInner>,
    log_debug: DebugWindows,
}

impl Default for RealtimeHub {
    fn default() -> Self {
        Self::new(RealtimeConfig::default())
    }
}

impl RealtimeHub {
    pub fn new(config: RealtimeConfig) -> Self {
        Self {
            config,
            next_conn_id: AtomicU64::new(1),
            log_debug: DebugWindows::default(),
            inner: Mutex::new(HubInner {
                active: HashMap::new(),
                devices: HashMap::new(),
                watch_enabled: false,
                watch_until: None,
                probe_history: HashMap::new(),
            }),
        }
    }

    pub fn config(&self) -> &RealtimeConfig {
        &self.config
    }

    /// Check whether this authenticated session can open a WebSocket within global capacity.
    /// Replacing an existing connection for the same `(user_id, device_id)` is always allowed.
    pub fn can_accept(&self, session: &AuthenticatedSession) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let key = DeviceKey {
            user_id: session.user_id,
            device_id: session.device_id.clone(),
        };
        inner.active.contains_key(&key) || inner.active.len() < self.config.max_connections
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner
            .lock()
            .map(|inner| inner.active.len())
            .unwrap_or(0)
    }

    /// Renew the admin live watch lease and notify connected devices if watch transitions on.
    pub fn touch_watch(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.watch_until = Some(Instant::now() + self.config.watch_ttl);
        if !inner.watch_enabled {
            inner.watch_enabled = true;
            for conn in inner.active.values() {
                let _ = conn
                    .tx
                    .try_send(HubCommand::Send(ServerEvent::Watch { enabled: true }));
            }
        }
    }

    /// Expire the watch lease if past its deadline, clearing live flow snapshots and notifying
    /// connected clients to stop streaming.
    pub fn check_watch_expiry(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.watch_enabled
            && inner
                .watch_until
                .is_none_or(|deadline| Instant::now() >= deadline)
        {
            inner.watch_enabled = false;
            inner.watch_until = None;
            for rt in inner.devices.values_mut() {
                rt.flows.clear();
                rt.partial = false;
            }
            for conn in inner.active.values() {
                let _ = conn
                    .tx
                    .try_send(HubCommand::Send(ServerEvent::Watch { enabled: false }));
            }
        }
    }

    pub fn is_watch_active(&self) -> bool {
        self.check_watch_expiry();
        self.inner
            .lock()
            .map(|inner| inner.watch_enabled)
            .unwrap_or(false)
    }

    fn watch_deadline(&self) -> Option<Instant> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        if inner.watch_enabled {
            inner.watch_until
        } else {
            None
        }
    }

    /// Notify all currently connected devices belonging to `user_id` of a new profile revision.
    pub fn notify_config_updated(&self, user_id: i64, revision: u64) {
        if revision == 0 {
            return;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        for (key, rt) in inner.devices.iter_mut() {
            if key.user_id == user_id && rt.failed_revision.is_some_and(|f| f < revision) {
                rt.failed_revision = None;
            }
        }
        probe::cancel_for_user(&mut inner, user_id);
        for conn in inner.active.values() {
            if conn.user_id == user_id {
                let _ = conn
                    .tx
                    .try_send(HubCommand::Send(ServerEvent::ConfigUpdated { revision }));
            }
        }
    }

    /// Immediately revoke and close any active WebSocket for `(user_id, device_id)`.
    pub fn notify_device_revoked(&self, user_id: i64, device_id: &str) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.devices.remove(&key);
        if let Some(conn) = inner.active.remove(&key) {
            let _ = conn.tx.try_send(HubCommand::RevokeAndClose);
        }
    }

    /// Immediately revoke and close all active WebSockets for `user_id` (disable / password reset).
    pub fn notify_user_revoked(&self, user_id: i64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.devices.retain(|key, _| key.user_id != user_id);
        let keys: Vec<DeviceKey> = inner
            .active
            .keys()
            .filter(|key| key.user_id == user_id)
            .cloned()
            .collect();
        for key in keys {
            if let Some(conn) = inner.active.remove(&key) {
                let _ = conn.tx.try_send(HubCommand::RevokeAndClose);
            }
        }
    }

    /// Immediately revoke and close the active WebSocket bound to `session_id` (logout).
    pub fn notify_session_revoked(&self, session_id: i64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.devices.retain(|_, rt| rt.session_id != session_id);
        let keys: Vec<DeviceKey> = inner
            .active
            .iter()
            .filter(|(_, conn)| conn.session_id == session_id)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            if let Some(conn) = inner.active.remove(&key) {
                let _ = conn.tx.try_send(HubCommand::RevokeAndClose);
            }
        }
    }

    /// Revoke any older session still connected for `(user_id, device_id)` after re-login.
    pub fn notify_device_session_rotated(
        &self,
        user_id: i64,
        device_id: &str,
        new_session_id: i64,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner
            .devices
            .get(&key)
            .is_some_and(|rt| rt.session_id != new_session_id)
        {
            inner.devices.remove(&key);
        }
        if inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.session_id != new_session_id)
        {
            if let Some(conn) = inner.active.remove(&key) {
                let _ = conn.tx.try_send(HubCommand::RevokeAndClose);
            }
        }
    }

    /// Open or close the debug log window of a device's login session. Returns whether a
    /// connected, log-capable client was told now; others learn it from their next connection.
    pub fn set_log_debug(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        enabled: bool,
    ) -> bool {
        self.log_debug
            .set(user_id, device_id, session_id, enabled);
        let debug_ms = self
            .log_debug
            .remaining_ms(user_id, device_id, session_id);
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let Some(conn) = inner
            .active
            .get_mut(&key)
            .filter(|conn| conn.session_id == session_id && conn.logs)
        else {
            return false;
        };
        conn.logs_stale = conn
            .tx
            .try_send(HubCommand::Send(ServerEvent::LogsConfig { debug_ms }))
            .is_err();
        !conn.logs_stale
    }

    /// Remaining debug time, and whether the session's connected client has been told of it.
    pub fn log_debug_status(&self, user_id: i64, device_id: &str, session_id: i64) -> (u64, bool) {
        let remaining_ms = self
            .log_debug
            .remaining_ms(user_id, device_id, session_id);
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let delivered = self.inner.lock().is_ok_and(|inner| {
            inner
                .active
                .get(&key)
                .is_some_and(|c| c.session_id == session_id && c.logs && !c.logs_stale)
        });
        (remaining_ms, delivered)
    }

    /// Mark this connection log-capable and return the remaining debug window.
    fn enable_logs(&self, user_id: i64, device_id: &str, conn_id: u64) -> u64 {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let mut session_id = None;
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(conn) = inner.active.get_mut(&key) {
                if conn.conn_id == conn_id {
                    conn.logs = true;
                    session_id = Some(conn.session_id);
                }
            }
        }
        session_id.map_or(0, |session_id| {
            self.log_debug
                .remaining_ms(user_id, device_id, session_id)
        })
    }

    fn register_connection(&self, session: &AuthenticatedSession) -> Option<RegisteredConnection> {
        self.check_watch_expiry();
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let key = DeviceKey {
            user_id: session.user_id,
            device_id: session.device_id.clone(),
        };
        if !inner.active.contains_key(&key) && inner.active.len() >= self.config.max_connections {
            return None;
        }
        if let Some(old) = inner.active.remove(&key) {
            let _ = old.tx.try_send(HubCommand::ReplacedClose);
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        inner.active.insert(
            key.clone(),
            ActiveConnection {
                conn_id,
                session_id: session.session_id,
                user_id: session.user_id,
                tx,
                logs: false,
                logs_stale: false,
                probe_capable: false,
                probe: None,
            },
        );

        let now = now_ms();
        let (prev_confirmed_revision, last_device_info) = match inner.devices.get_mut(&key) {
            Some(rt) if rt.session_id == session.session_id => {
                rt.last_seen_at_ms = now;
                rt.flows.clear();
                rt.partial = false;
                let rev = if rt.revision > 0 && rt.failed_revision.is_none() {
                    Some(rt.revision)
                } else {
                    None
                };
                (rev, rt.last_device_info.clone())
            }
            _ => {
                inner.devices.insert(
                    key,
                    DeviceRuntime {
                        session_id: session.session_id,
                        last_seen_at_ms: now,
                        revision: 0,
                        failed_revision: None,
                        failure: None,
                        state: "disconnected",
                        uploaded: 0,
                        downloaded: 0,
                        active_tcp: 0,
                        partial: false,
                        flows: Vec::new(),
                        last_device_info: None,
                    },
                );
                (None, None)
            }
        };

        Some(RegisteredConnection {
            conn_id,
            cmd_rx: rx,
            prev_confirmed_rev: prev_confirmed_revision,
            last_device_info,
            watch_active: inner.watch_enabled,
        })
    }

    fn unregister_connection(&self, user_id: i64, device_id: &str, conn_id: u64) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let is_current = inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id);
        if is_current {
            inner.active.remove(&key);
            if let Some(rt) = inner.devices.get_mut(&key) {
                rt.state = "disconnected";
                rt.active_tcp = 0;
                rt.partial = false;
                rt.flows.clear();
            }
        }
    }

    fn purge_revoked_connection(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            inner.active.remove(&key);
        }
        if inner
            .devices
            .get(&key)
            .is_some_and(|rt| rt.session_id == session_id)
        {
            inner.devices.remove(&key);
        }
    }

    /// Config revision this session last reported over the WebSocket; `0` if unknown.
    pub(crate) fn reported_revision(&self, user_id: i64, device_id: &str, session_id: i64) -> u64 {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        self.inner.lock().map_or(0, |inner| {
            inner
                .devices
                .get(&key)
                .filter(|rt| rt.session_id == session_id)
                .map_or(0, |rt| rt.revision)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_heartbeat(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
        revision: u64,
        state: &'static str,
        uploaded: u64,
        downloaded: u64,
        active_tcp: u64,
    ) -> bool {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if !inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            return false;
        }
        let now = now_ms();
        let entry = inner.devices.entry(key).or_insert_with(|| DeviceRuntime {
            session_id,
            last_seen_at_ms: now,
            revision: 0,
            failed_revision: None,
            failure: None,
            state: "disconnected",
            uploaded: 0,
            downloaded: 0,
            active_tcp: 0,
            partial: false,
            flows: Vec::new(),
            last_device_info: None,
        });
        entry.session_id = session_id;
        entry.last_seen_at_ms = now;
        entry.revision = revision;
        if entry.failed_revision.is_some_and(|f| revision >= f) {
            entry.failed_revision = None;
        }
        entry.state = state;
        entry.uploaded = uploaded;
        entry.downloaded = downloaded;
        entry.active_tcp = active_tcp;
        true
    }

    fn record_probe_capability(&self, user_id: i64, device_id: &str, conn_id: u64, capable: bool) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if let Some(conn) = inner.active.get_mut(&key) {
            if conn.conn_id == conn_id {
                conn.probe_capable = capable;
            }
        }
    }

    fn record_device_info(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
        info: DeviceInfo,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            return;
        }
        if let Some(rt) = inner.devices.get_mut(&key) {
            if rt.session_id == session_id {
                rt.last_device_info = Some(info);
            }
        }
    }

    fn record_connections(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
        flows: Vec<LiveFlowRow>,
        partial: bool,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            return;
        }
        let now = now_ms();
        let entry = inner.devices.entry(key).or_insert_with(|| DeviceRuntime {
            session_id,
            last_seen_at_ms: now,
            revision: 0,
            failed_revision: None,
            failure: None,
            state: "disconnected",
            uploaded: 0,
            downloaded: 0,
            active_tcp: 0,
            partial: false,
            flows: Vec::new(),
            last_device_info: None,
        });
        entry.session_id = session_id;
        entry.last_seen_at_ms = now;
        entry.flows = flows;
        entry.partial = partial;
    }

    fn record_config_applied(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
        revision: u64,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            return;
        }
        let now = now_ms();
        let entry = inner.devices.entry(key).or_insert_with(|| DeviceRuntime {
            session_id,
            last_seen_at_ms: now,
            revision: 0,
            failed_revision: None,
            failure: None,
            state: "disconnected",
            uploaded: 0,
            downloaded: 0,
            active_tcp: 0,
            partial: false,
            flows: Vec::new(),
            last_device_info: None,
        });
        entry.session_id = session_id;
        entry.last_seen_at_ms = now;
        entry.revision = revision;
        if entry.failed_revision.is_some_and(|f| revision >= f) {
            entry.failed_revision = None;
        }
    }

    fn record_config_failed(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        conn_id: u64,
        revision: u64,
        failure: Option<ConfigFailureDto>,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if !inner
            .active
            .get(&key)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            return;
        }
        let now = now_ms();
        let entry = inner.devices.entry(key).or_insert_with(|| DeviceRuntime {
            session_id,
            last_seen_at_ms: now,
            revision: 0,
            failed_revision: None,
            failure: None,
            state: "disconnected",
            uploaded: 0,
            downloaded: 0,
            active_tcp: 0,
            partial: false,
            flows: Vec::new(),
            last_device_info: None,
        });
        entry.session_id = session_id;
        entry.last_seen_at_ms = now;
        entry.failed_revision = Some(revision);
        entry.failure = failure;
    }

    fn clear_stale_failure(&self, user_id: i64, device_id: &str, new_target_revision: u64) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(rt) = inner.devices.get_mut(&key) {
                if rt.failed_revision.is_some_and(|f| f < new_target_revision) {
                    rt.failed_revision = None;
                }
            }
        }
    }

    /// Build the admin live snapshot, merging all current non-revoked DB sessions (even when
    /// offline) with live in-memory WebSocket state strictly matched by `(user_id, device_id, session_id)`.
    pub fn build_live_snapshot(&self, store: &Store) -> Result<Vec<LiveDeviceDto>, StoreError> {
        self.check_watch_expiry();

        let users = store.list_users()?;
        let sessions = store.list_devices(None, false)?;

        let mut user_map: HashMap<String, (i64, bool, u64)> = HashMap::with_capacity(users.len());
        for u in users {
            user_map.insert(u.email, (u.id, u.disabled, u.profile_revision.unwrap_or(0)));
        }

        // Deduplicate active sessions per (email, device_id), retaining the latest session_id.
        let mut current_sessions: HashMap<(String, String), (i64, i64, i64, u64)> = HashMap::new();
        for s in sessions {
            let Some(&(user_id, disabled, target_revision)) = user_map.get(&s.email) else {
                continue;
            };
            if disabled || s.revoked_at_ms.is_some() {
                continue;
            }
            let dedup_key = (s.email, s.device_id);
            current_sessions
                .entry(dedup_key)
                .and_modify(|existing| {
                    if s.session_id > existing.1 {
                        *existing = (user_id, s.session_id, s.last_seen_at_ms, target_revision);
                    }
                })
                .or_insert((user_id, s.session_id, s.last_seen_at_ms, target_revision));
        }

        let inner = self
            .inner
            .lock()
            .map_err(|_| StoreError::Database(anyhow::anyhow!("realtime hub mutex poisoned")))?;

        let mut devices = Vec::with_capacity(current_sessions.len());
        for ((email, device_id), (user_id, session_id, db_last_seen_at, target_revision)) in
            current_sessions
        {
            let key = DeviceKey {
                user_id,
                device_id: device_id.clone(),
            };
            let online = inner
                .active
                .get(&key)
                .is_some_and(|conn| conn.session_id == session_id);
            let rt = inner
                .devices
                .get(&key)
                .filter(|r| r.session_id == session_id);

            let last_seen_at = rt
                .map(|r| r.last_seen_at_ms.max(db_last_seen_at))
                .unwrap_or(db_last_seen_at);
            let revision = rt.map(|r| r.revision).unwrap_or(0);
            let state = if online {
                rt.map(|r| r.state).unwrap_or("disconnected")
            } else {
                "disconnected"
            };
            let apply_status = if !online {
                "offline"
            } else if target_revision > 0
                && rt.and_then(|r| r.failed_revision) == Some(target_revision)
            {
                "failed"
            } else if target_revision > 0 && revision >= target_revision {
                "applied"
            } else {
                "pending"
            };

            let failure = if apply_status == "failed" {
                rt.and_then(|r| r.failure.clone())
            } else {
                None
            };

            let (uploaded, downloaded, active_tcp, partial, flows) = if online {
                match rt {
                    Some(r) => (
                        r.uploaded,
                        r.downloaded,
                        r.active_tcp,
                        r.partial,
                        r.flows.clone(),
                    ),
                    None => (0, 0, 0, false, Vec::new()),
                }
            } else {
                (0, 0, 0, false, Vec::new())
            };

            devices.push(LiveDeviceDto {
                email,
                device_id,
                online,
                last_seen_at,
                revision,
                target_revision,
                state: state.to_string(),
                apply_status: apply_status.to_string(),
                failure,
                uploaded,
                downloaded,
                active_tcp,
                partial,
                flows,
            });
        }

        devices.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
                .then_with(|| a.email.cmp(&b.email))
                .then_with(|| a.device_id.cmp(&b.device_id))
        });

        Ok(devices)
    }
}

/// Handle one authenticated client WebSocket session on `GET /v1/events`.
pub async fn handle_ws_connection(
    mut socket: WebSocket,
    session: AuthenticatedSession,
    token_hash: String,
    store: Store,
    hub: Arc<RealtimeHub>,
) {
    let initial_target_rev = {
        let store_clone = store.clone();
        let uid = session.user_id;
        task::spawn_blocking(move || store_clone.get_profile_by_user_id(uid))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .map(|p| p.revision)
            .unwrap_or(0)
    };

    let Some(RegisteredConnection {
        conn_id,
        mut cmd_rx,
        prev_confirmed_rev,
        last_device_info: mut last_persisted_device_info,
        watch_active,
    }) = hub.register_connection(&session)
    else {
        let _ = socket.close().await;
        return;
    };

    let (mut ws_sink, mut ws_stream) = socket.split();

    let mut last_known_target_rev = initial_target_rev;
    let mut pushed_on_this_conn: Option<u64> = None;

    // Reconcile current profile revision immediately upon connect/reconnect unless this same
    // session already confirmed the exact current target revision prior to reconnect.
    if initial_target_rev > 0 && prev_confirmed_rev != Some(initial_target_rev) {
        if send_server_event(
            &mut ws_sink,
            &ServerEvent::ConfigUpdated {
                revision: initial_target_rev,
            },
        )
        .await
        .is_err()
        {
            hub.unregister_connection(session.user_id, &session.device_id, conn_id);
            return;
        }
        pushed_on_this_conn = Some(initial_target_rev);
    }

    if watch_active
        && send_server_event(&mut ws_sink, &ServerEvent::Watch { enabled: true })
            .await
            .is_err()
    {
        hub.unregister_connection(session.user_id, &session.device_id, conn_id);
        return;
    }

    let db_poll_dur = hub.config.db_poll_interval.max(Duration::from_millis(25));
    let mut db_poll = time::interval_at(Instant::now() + db_poll_dur, db_poll_dur);
    db_poll.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let ping_dur = hub.config.ping_interval.max(Duration::from_millis(50));
    let mut ping_timer = time::interval_at(Instant::now() + ping_dur, ping_dur);
    ping_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut last_activity = Instant::now();
    let mut invalid_messages: usize = 0;
    let mut logs_enabled = false;
    let mut log_budget = UploadBudget::default();

    loop {
        let watch_deadline = hub.watch_deadline();

        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(HubCommand::Send(event)) => {
                        if let ServerEvent::ConfigUpdated { revision } = event {
                            if revision > last_known_target_rev {
                                last_known_target_rev = revision;
                            }
                            if pushed_on_this_conn == Some(revision) {
                                continue;
                            }
                            pushed_on_this_conn = Some(revision);
                        }
                        if send_server_event(&mut ws_sink, &event).await.is_err() {
                            break;
                        }
                    }
                    Some(HubCommand::RevokeAndClose) => {
                        let _ = send_server_event(&mut ws_sink, &ServerEvent::SessionRevoked).await;
                        let _ = ws_sink.send(Message::Close(None)).await;
                        break;
                    }
                    Some(HubCommand::ReplacedClose) | None => {
                        let _ = ws_sink.send(Message::Close(None)).await;
                        break;
                    }
                }
            }

            incoming = ws_stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_activity = Instant::now();
                        if text.len() > MAX_WS_MESSAGE_BYTES {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            break;
                        }
                        match serde_json::from_str::<ClientEvent>(&text) {
                            Ok(ClientEvent::Heartbeat {
                                revision,
                                state,
                                uploaded,
                                downloaded,
                                active_tcp,
                                device_info,
                                logs,
                                capabilities,
                            }) => {
                                let Some(valid_state) = sanitize_tunnel_state(&state) else {
                                    invalid_messages += 1;
                                    if invalid_messages > MAX_INVALID_CLIENT_MESSAGES {
                                        let _ = ws_sink.send(Message::Close(None)).await;
                                        break;
                                    }
                                    continue;
                                };
                                let recorded = hub.record_heartbeat(
                                    session.user_id,
                                    &session.device_id,
                                    session.session_id,
                                    conn_id,
                                    revision,
                                    valid_state,
                                    uploaded,
                                    downloaded,
                                    active_tcp,
                                );
                                if recorded {
                                    hub.record_probe_capability(
                                        session.user_id,
                                        &session.device_id,
                                        conn_id,
                                        capabilities
                                            .as_array()
                                            .is_some_and(|c| c.iter().any(|v| v == "probe")),
                                    );
                                    if let Some(info) =
                                        device_info.as_ref().and_then(sanitize_device_info)
                                    {
                                        if !last_persisted_device_info
                                            .as_ref()
                                            .is_some_and(|cached| cached.covers(&info))
                                        {
                                            let store_clone = store.clone();
                                            let session_id = session.session_id;
                                            let user_id = session.user_id;
                                            let device_id = session.device_id.clone();
                                            if let Ok(Ok(
                                                DeviceInfoWriteOutcome::Updated(merged)
                                                | DeviceInfoWriteOutcome::Unchanged(merged),
                                            )) = task::spawn_blocking(move || {
                                                store_clone.upsert_device_info_for_session(
                                                    session_id, user_id, &device_id, &info,
                                                )
                                            })
                                            .await
                                            {
                                                last_persisted_device_info = Some(merged.clone());
                                                hub.record_device_info(
                                                    session.user_id,
                                                    &session.device_id,
                                                    session.session_id,
                                                    conn_id,
                                                    merged,
                                                );
                                            }
                                        }
                                    }
                                }
                                if logs.as_bool() == Some(true) && !logs_enabled {
                                    logs_enabled = true;
                                    let debug_ms = hub.enable_logs(
                                        session.user_id,
                                        &session.device_id,
                                        conn_id,
                                    );
                                    if send_server_event(
                                        &mut ws_sink,
                                        &ServerEvent::LogsConfig { debug_ms },
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                // If client reports an older revision than the current target and
                                // we haven't pushed that target on this connection yet, reconcile now.
                                if last_known_target_rev > 0
                                    && revision < last_known_target_rev
                                    && pushed_on_this_conn != Some(last_known_target_rev)
                                {
                                    pushed_on_this_conn = Some(last_known_target_rev);
                                    if send_server_event(
                                        &mut ws_sink,
                                        &ServerEvent::ConfigUpdated {
                                            revision: last_known_target_rev,
                                        },
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Ok(ClientEvent::Logs { entries }) => {
                                if logs_enabled {
                                    let allow_debug = hub
                                        .log_debug
                                        .accepts_debug(
                                            session.user_id,
                                            &session.device_id,
                                            session.session_id,
                                        );
                                    let entries = log_budget.sanitize(&entries, allow_debug);
                                    let store_clone = store.clone();
                                    let user_id = session.user_id;
                                    let device_id = session.device_id.clone();
                                    let written = task::spawn_blocking(move || {
                                        store_clone.record_runtime_logs(
                                            user_id, &device_id, &entries, now_ms(),
                                        )
                                    })
                                    .await;
                                    if !matches!(written, Ok(Ok(()))) {
                                        eprintln!("warning: failed to store client runtime logs");
                                    }
                                }
                            }
                            Ok(ClientEvent::ProbeResult { id, results, error }) => {
                                hub.record_probe_result(
                                    session.user_id,
                                    &session.device_id,
                                    conn_id,
                                    &id,
                                    &results,
                                    error.as_deref(),
                                );
                            }
                            Ok(ClientEvent::Connections { flows, partial }) => {
                                let truncated = flows.len() > MAX_LIVE_FLOWS;
                                let sanitized: Vec<LiveFlowRow> = flows
                                    .into_iter()
                                    .take(MAX_LIVE_FLOWS)
                                    .filter_map(sanitize_live_flow_row)
                                    .collect();
                                hub.record_connections(
                                    session.user_id,
                                    &session.device_id,
                                    session.session_id,
                                    conn_id,
                                    sanitized,
                                    partial || truncated,
                                );
                            }
                            Ok(ClientEvent::ConfigApplied { revision }) => {
                                hub.record_config_applied(
                                    session.user_id,
                                    &session.device_id,
                                    session.session_id,
                                    conn_id,
                                    revision,
                                );
                            }
                            Ok(ClientEvent::ConfigFailed {
                                revision,
                                resource,
                                stage,
                                reason,
                            }) => {
                                hub.record_config_failed(
                                    session.user_id,
                                    &session.device_id,
                                    session.session_id,
                                    conn_id,
                                    revision,
                                    ConfigFailureDto::sanitize(&resource, &stage, &reason),
                                );
                            }
                            Err(_) => {
                                invalid_messages += 1;
                                if invalid_messages > MAX_INVALID_CLIENT_MESSAGES {
                                    let _ = ws_sink.send(Message::Close(None)).await;
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {
                        last_activity = Instant::now();
                    }
                    Some(Ok(Message::Binary(_))) => {
                        invalid_messages += 1;
                        if invalid_messages > MAX_INVALID_CLIENT_MESSAGES {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        // Unregister before flushing so the hub slot and online status reflect the
                        // closed session immediately, even if flushing stalls on a silent peer.
                        hub.unregister_connection(session.user_id, &session.device_id, conn_id);
                        flush_close_reply(&mut ws_sink, WS_CLOSE_FLUSH_TIMEOUT).await;
                        return;
                    }
                    Some(Err(_)) | None => {
                        break;
                    }
                }
            }

            _ = db_poll.tick() => {
                let store_clone = store.clone();
                let hash_clone = token_hash.clone();
                let expected_session_id = session.session_id;
                let uid = session.user_id;

                let check = task::spawn_blocking(move || -> Result<Option<u64>, StoreError> {
                    let Some(active) = store_clone.authenticate_token_hash(&hash_clone)? else {
                        return Ok(None);
                    };
                    if active.session_id != expected_session_id {
                        return Ok(None);
                    }
                    let rev = store_clone
                        .get_profile_by_user_id(uid)?
                        .map(|p| p.revision)
                        .unwrap_or(0);
                    Ok(Some(rev))
                })
                .await;

                match check {
                    Ok(Ok(None)) => {
                        let _ = send_server_event(&mut ws_sink, &ServerEvent::SessionRevoked).await;
                        let _ = ws_sink.send(Message::Close(None)).await;
                        hub.purge_revoked_connection(
                            session.user_id,
                            &session.device_id,
                            session.session_id,
                            conn_id,
                        );
                        return;
                    }
                    Ok(Ok(Some(rev))) => {
                        if rev > last_known_target_rev {
                            last_known_target_rev = rev;
                            hub.clear_stale_failure(session.user_id, &session.device_id, rev);
                            if pushed_on_this_conn != Some(rev) {
                                pushed_on_this_conn = Some(rev);
                                if send_server_event(
                                    &mut ws_sink,
                                    &ServerEvent::ConfigUpdated { revision: rev },
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    // Transient DB or join error: keep the session alive and retry next tick.
                    Ok(Err(_)) | Err(_) => {}
                }
            }

            _ = ping_timer.tick() => {
                if last_activity.elapsed() >= hub.config.idle_timeout {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    break;
                }
                if ws_sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }

            _ = async {
                match watch_deadline {
                    Some(deadline) => time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                hub.check_watch_expiry();
            }
        }
    }

    hub.unregister_connection(session.user_id, &session.device_id, conn_id);
}

async fn send_server_event(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    event: &ServerEvent,
) -> Result<(), axum::Error> {
    let payload = serde_json::to_string(event).unwrap_or_default();
    sink.send(Message::Text(payload.into())).await
}

/// Flush the close response queued automatically by tungstenite when reading a `Close` frame,
/// bounded by `wait` so a peer that stops reading cannot stall connection teardown.
async fn flush_close_reply<S>(sink: &mut S, wait: Duration)
where
    S: Sink<Message> + Unpin,
{
    let _ = time::timeout(wait, sink.flush()).await;
}

pub fn sanitize_tunnel_state(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "connected" => Some("connected"),
        "disconnected" => Some("disconnected"),
        "connecting" => Some("connecting"),
        "disconnecting" => Some("disconnecting"),
        "error" => Some("error"),
        _ => None,
    }
}

pub fn sanitize_network(raw: &str) -> Option<String> {
    sanitize_diagnostic_network(raw).ok()
}

pub fn sanitize_live_status(raw: &str) -> Option<String> {
    sanitize_diagnostic_status(raw, true).ok()
}

pub fn sanitize_ended_status(raw: &str) -> Option<String> {
    sanitize_diagnostic_status(raw, false).ok()
}

fn sanitize_live_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_DIAGNOSTIC_LABEL_CHARS
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\''))
        || trimmed.contains("://")
        || trimmed.contains('@')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_live_label(field: &str, raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    sanitize_diagnostic_label(field, raw).unwrap_or_default()
}

fn sanitize_live_flow_row(input: LiveFlowInput) -> Option<LiveFlowRow> {
    let id = sanitize_live_id(&input.id)?;
    let started_at = input.started_at;
    let ended_at = if input.ended_at > 0 {
        input.ended_at.max(started_at)
    } else {
        0
    };
    let domain = if input.domain.trim().is_empty() {
        String::new()
    } else {
        sanitize_diagnostic_domain(input.domain.trim()).unwrap_or_default()
    };
    let rule = sanitize_live_label("rule", &input.rule);
    let policy = sanitize_live_label("policy", &input.policy);
    let outbound = sanitize_live_label("outbound", &input.outbound);
    // Same bounds as history routes; rejected whole so a shortened chain never poses as another.
    let route = serde_json::from_value::<Vec<String>>(input.route)
        .ok()
        .and_then(|hops| sanitize_diagnostic_route(&hops).ok())
        .unwrap_or_default();
    let network = input.network.as_deref().and_then(sanitize_network);
    let status = input.status.as_deref().and_then(sanitize_live_status);
    let detail = FlowDetail::sanitize(&input.detail, status.as_deref());
    let status = FlowDetail::admin_status(status, detail.as_ref());

    Some(LiveFlowRow {
        id,
        started_at,
        ended_at,
        domain,
        uploaded: input.uploaded,
        downloaded: input.downloaded,
        rule,
        policy,
        outbound,
        route,
        count: input.count.max(1),
        network,
        status,
        latency_ms: input.latency_ms,
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_live_flow_strips_raw_ips_urls_and_invalid_enums() {
        let row = sanitize_live_flow_row(LiveFlowInput {
            id: "flow-1".into(),
            started_at: 1_700_000_000_000,
            ended_at: 0,
            domain: "1.2.3.4".into(),
            uploaded: 10,
            downloaded: 20,
            rule: "https://evil.example/rule".into(),
            policy: "Proxy".into(),
            outbound: "192.168.1.1:443".into(),
            route: serde_json::Value::Null,
            count: 0,
            network: Some("ICMP".into()),
            status: Some("pwned".into()),
            latency_ms: Some(42),
            detail: serde_json::Value::Null,
        })
        .expect("valid id keeps row");

        assert_eq!(row.domain, "");
        assert_eq!(row.rule, "");
        assert_eq!(row.policy, "Proxy");
        assert_eq!(row.outbound, "");
        assert_eq!(row.count, 1);
        assert_eq!(row.network, None);
        assert_eq!(row.status, None);
        assert_eq!(row.latency_ms, Some(42));
    }

    #[test]
    fn sanitize_live_flow_preserves_valid_fields_and_rejects_bad_id() {
        assert!(sanitize_live_flow_row(LiveFlowInput {
            id: "<script>alert(1)</script>".into(),
            started_at: 100,
            ended_at: 0,
            domain: "api.example.com".into(),
            uploaded: 1,
            downloaded: 2,
            rule: "MATCH".into(),
            policy: "DIRECT".into(),
            outbound: "DIRECT".into(),
            route: serde_json::Value::Null,
            count: 2,
            network: Some("TCP".into()),
            status: Some("active".into()),
            latency_ms: None,
            detail: serde_json::Value::Null,
        })
        .is_none());

        let valid = sanitize_live_flow_row(LiveFlowInput {
            id: "flow-ok-1".into(),
            started_at: 100,
            ended_at: 0,
            domain: "API.Example.COM.".into(),
            uploaded: 100,
            downloaded: 200,
            rule: "DOMAIN-SUFFIX".into(),
            policy: "Proxy".into(),
            outbound: "HK-01".into(),
            route: serde_json::Value::Null,
            count: 1,
            network: Some("UDP".into()),
            status: Some("ACTIVE".into()),
            latency_ms: None,
            detail: serde_json::Value::Null,
        })
        .expect("valid flow");

        assert_eq!(valid.domain, "api.example.com");
        assert_eq!(valid.network.as_deref(), Some("udp"));
        assert_eq!(valid.status.as_deref(), Some("active"));
        assert_eq!(valid.latency_ms, None);
    }

    #[test]
    fn sanitize_live_flow_keeps_whole_chain_or_none() {
        let row = |route: serde_json::Value| {
            let input: LiveFlowInput =
                serde_json::from_value(serde_json::json!({"id": "f", "route": route}))
                    .expect("any route value parses");
            serde_json::to_value(sanitize_live_flow_row(input).expect("row is kept")).unwrap()
        };
        let chain = serde_json::json!(["HK-01", "香港自动", "节点选择"]);
        assert_eq!(row(chain.clone())["route"], chain);
        for bad in [
            serde_json::Value::Null,
            serde_json::json!("HK-01"),
            serde_json::json!(["HK-01", 1]),
            serde_json::json!(["HK-01", "10.0.0.1", "节点选择"]),
            serde_json::json!(["x".repeat(129)]),
            serde_json::json!(vec!["g"; 17]),
        ] {
            assert!(row(bad.clone()).get("route").is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn flush_close_reply_times_out_for_stalled_sink() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct PendingFlushSink {
            flush_calls: usize,
        }

        impl Sink<Message> for PendingFlushSink {
            type Error = ();

            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
                Ok(())
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                self.flush_calls += 1;
                Poll::Pending
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
        }

        let mut sink = PendingFlushSink { flush_calls: 0 };
        time::timeout(
            Duration::from_millis(500),
            flush_close_reply(&mut sink, Duration::from_millis(30)),
        )
        .await
        .expect("flush_close_reply must return once timeout elapses");
        assert!(sink.flush_calls >= 1, "expected poll_flush to be invoked");
    }
}
