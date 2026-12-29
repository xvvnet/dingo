//! Fixed diagnostics sent to one online device over its authenticated WebSocket.
//!
//! A pending probe lives inside the connection that carries it, so a replaced, revoked or closed
//! connection drops it and no other session can answer. The waiter never runs on the socket task.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio::time::Instant;
use uuid::Uuid;

use super::{DeviceKey, HubCommand, HubInner, RealtimeHub, ServerEvent};

pub const MAX_PROBE_ROWS: usize = 512;
pub const MAX_PENDING_PROBES: usize = 32;
/// Least time between two probes of one device.
pub const PROBE_MIN_INTERVAL: Duration = Duration::from_secs(3);
/// Downloads spend the user's data, so they are rarer.
pub const DOWNLOAD_MIN_INTERVAL: Duration = Duration::from_secs(60);
const MAX_NAME_CHARS: usize = 128;
const MAX_TOKEN_BYTES: usize = 32;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeKind {
    Health,
    Node,
    All,
    Dns,
    Current,
    Download,
}

impl ProbeKind {
    /// Longer than the device's own limit for the same kind.
    pub const fn timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Health | Self::Current => 10,
            Self::Node | Self::Dns => 20,
            Self::Download => 45,
            Self::All => 60,
        })
    }
}

/// The `probe` server event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCommand {
    pub id: String,
    pub revision: u64,
    pub kind: ProbeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub checked_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProbeRow {
    /// Rebuild one client row from allowlisted fields; a row without `ok` is dropped.
    fn sanitize(raw: &Value) -> Option<Self> {
        let name = |key: &str| {
            raw.get(key)
                .and_then(Value::as_str)
                .filter(|v| {
                    !v.is_empty()
                        && v.chars().count() <= MAX_NAME_CHARS
                        && !v.chars().any(char::is_control)
                        && !v.contains("://")
                })
                .map(str::to_owned)
        };
        let token = |key: &str| {
            raw.get(key)
                .and_then(Value::as_str)
                .filter(|v| {
                    !v.is_empty()
                        && v.len() <= MAX_TOKEN_BYTES
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
                .map(str::to_owned)
        };
        let number = |key: &str| {
            raw.get(key)
                .and_then(Value::as_u64)
                .map(|v| v.min(MAX_SAFE_INTEGER))
        };
        Some(Self {
            ok: raw.get("ok")?.as_bool()?,
            node: name("node"),
            group: name("group"),
            protocol: token("protocol"),
            latency_ms: number("latencyMs"),
            checked_at: number("checkedAt").unwrap_or(0),
            bytes: number("bytes"),
            duration_ms: number("durationMs"),
            reason: token("reason"),
        })
    }
}

/// Why the device reported no results. Unrecognised text becomes `Failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    Unsupported,
    Busy,
    Timeout,
    Revision,
    Inactive,
    UnknownNode,
    Failed,
}

impl DeviceError {
    fn parse(raw: &str) -> Self {
        match raw {
            "unsupported" => Self::Unsupported,
            "busy" => Self::Busy,
            "timeout" => Self::Timeout,
            "revision" => Self::Revision,
            "inactive" => Self::Inactive,
            "unknownNode" => Self::UnknownNode,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Results(Vec<ProbeRow>),
    Device(DeviceError),
    /// A new configuration was published while the probe ran.
    ConfigChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeRefusal {
    Offline,
    Unsupported,
    Inactive,
    Revision,
    Busy,
    ServerBusy,
    RateLimited(u64),
}

pub(super) struct PendingProbe {
    id: String,
    tx: oneshot::Sender<ProbeOutcome>,
}

/// An accepted probe. Dropping it releases the device's slot.
pub struct ProbeTicket<'a> {
    hub: &'a RealtimeHub,
    key: DeviceKey,
    pub id: String,
}

impl Drop for ProbeTicket<'_> {
    fn drop(&mut self) {
        let Ok(mut inner) = self.hub.inner.lock() else {
            return;
        };
        if let Some(conn) = inner.active.get_mut(&self.key) {
            if conn.probe.as_ref().is_some_and(|p| p.id == self.id) {
                conn.probe = None;
            }
        }
    }
}

impl RealtimeHub {
    /// Send a probe to the device's current connection for `session_id`.
    pub fn begin_probe(
        &self,
        user_id: i64,
        device_id: &str,
        session_id: i64,
        revision: u64,
        kind: ProbeKind,
        node: Option<String>,
    ) -> Result<(ProbeTicket<'_>, oneshot::Receiver<ProbeOutcome>), ProbeRefusal> {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let mut inner = self.inner.lock().map_err(|_| ProbeRefusal::ServerBusy)?;
        let conn = inner
            .active
            .get(&key)
            .filter(|c| c.session_id == session_id)
            .ok_or(ProbeRefusal::Offline)?;
        if !conn.probe_capable {
            return Err(ProbeRefusal::Unsupported);
        }
        if conn.probe.is_some() {
            return Err(ProbeRefusal::Busy);
        }
        let runtime = inner
            .devices
            .get(&key)
            .filter(|r| r.session_id == session_id)
            .ok_or(ProbeRefusal::Offline)?;
        if runtime.state != "connected" {
            return Err(ProbeRefusal::Inactive);
        }
        if runtime.revision != revision {
            return Err(ProbeRefusal::Revision);
        }
        if inner.active.values().filter(|c| c.probe.is_some()).count() >= MAX_PENDING_PROBES {
            return Err(ProbeRefusal::ServerBusy);
        }

        let download = kind == ProbeKind::Download;
        let now = Instant::now();
        check_rate(&mut inner, &key, download, now)?;

        let id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        let conn = inner.active.get_mut(&key).ok_or(ProbeRefusal::Offline)?;
        conn.tx
            .try_send(HubCommand::Send(ServerEvent::Probe(ProbeCommand {
                id: id.clone(),
                revision,
                kind,
                node,
            })))
            .map_err(|_| ProbeRefusal::ServerBusy)?;
        conn.probe = Some(PendingProbe { id: id.clone(), tx });
        inner.probe_history.insert((key.clone(), false), now);
        if download {
            inner.probe_history.insert((key.clone(), true), now);
        }
        Ok((ProbeTicket { hub: self, key, id }, rx))
    }

    /// Complete the probe `id` of this exact connection; late and foreign replies are ignored.
    pub(super) fn record_probe_result(
        &self,
        user_id: i64,
        device_id: &str,
        conn_id: u64,
        id: &str,
        results: &[Value],
        error: Option<&str>,
    ) {
        let key = DeviceKey {
            user_id,
            device_id: device_id.to_string(),
        };
        let outcome = match error {
            Some(error) => ProbeOutcome::Device(DeviceError::parse(error)),
            None => ProbeOutcome::Results(
                results
                    .iter()
                    .take(MAX_PROBE_ROWS)
                    .filter_map(ProbeRow::sanitize)
                    .collect(),
            ),
        };
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let pending = inner
            .active
            .get_mut(&key)
            .filter(|c| c.conn_id == conn_id)
            .filter(|c| c.probe.as_ref().is_some_and(|p| p.id == id))
            .and_then(|c| c.probe.take());
        if let Some(pending) = pending {
            let _ = pending.tx.send(outcome);
        }
    }
}

/// Fail this user's pending probes: their revision is no longer the published one.
pub(super) fn cancel_for_user(inner: &mut HubInner, user_id: i64) {
    for conn in inner.active.values_mut() {
        if conn.user_id == user_id {
            if let Some(pending) = conn.probe.take() {
                let _ = pending.tx.send(ProbeOutcome::ConfigChanged);
            }
        }
    }
}

fn check_rate(
    inner: &mut HubInner,
    key: &DeviceKey,
    download: bool,
    now: Instant,
) -> Result<(), ProbeRefusal> {
    inner.probe_history.retain(|(_, download), at| {
        now.duration_since(*at)
            < if *download {
                DOWNLOAD_MIN_INTERVAL
            } else {
                PROBE_MIN_INTERVAL
            }
    });
    let limits = [(false, PROBE_MIN_INTERVAL), (true, DOWNLOAD_MIN_INTERVAL)];
    for (class, interval) in limits.into_iter().take(1 + usize::from(download)) {
        if let Some(at) = inner.probe_history.get(&(key.clone(), class)) {
            let wait = interval.saturating_sub(now.duration_since(*at));
            return Err(ProbeRefusal::RateLimited(
                wait.as_millis().div_ceil(1000) as u64
            ));
        }
    }
    Ok(())
}
