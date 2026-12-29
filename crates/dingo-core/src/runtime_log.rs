//! Bounded in-memory buffer of structured Dingo fault events, uploaded over `/v1/events`.
//!
//! Privacy is structural: an entry holds only closed values, a timestamp and a count, so raw
//! errors, system logs, credentials, configuration and payloads cannot be represented. The one
//! exception is node health (see [`RuntimeLog::record_health`]), which names the node or group.
//! Nothing is written to disk. Warnings and errors are always kept; debug events only while an
//! administrator's debug window is open (at most [`MAX_DEBUG_MS`]).

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::probe::ProbeRow;
use crate::types::{ConfigFailure, ConfigReason, ConfigResource, ConfigStage, TunnelState};

/// Buffered entries awaiting upload.
pub const MAX_BUFFERED_LOGS: usize = 128;
/// Entries per `logs` WebSocket message.
pub const MAX_LOG_BATCH: usize = 32;
/// Longest debug window a server can open.
pub const MAX_DEBUG_MS: u64 = 10 * 60 * 1000;
/// Repeats within this long of the first occurrence only raise `count`.
const DEDUP_WINDOW_MS: u64 = 60 * 1000;
/// How often the realtime loops read the engine's recorded node health.
pub const HEALTH_READ_INTERVAL_MS: u64 = 60 * 1000;
/// Most new health warnings from one read; the rest follow on later reads.
const MAX_HEALTH_WARNINGS: usize = MAX_LOG_BATCH / 2;
/// Process-wide, so a read started before [`RuntimeLog::clear`] never matches a later one.
static HEALTH_READ_ID: AtomicU64 = AtomicU64::new(1);

/// One permitted health read, from [`RuntimeLog::health_due`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthRead(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Warn,
    Error,
}

/// Every event a client can report. `module` and `code` are mirrored by the server allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEvent {
    ControlConnected,
    ControlConnectFailed,
    ControlConnectionLost,
    ControlHeartbeatTimeout,
    ConfigApplied,
    ConfigFailed(ConfigFailure),
    TunnelState(TunnelState),
    TunnelStartFailed(ConfigFailure),
    TunnelConfigExpired,
}

struct Described {
    level: LogLevel,
    module: &'static str,
    code: &'static str,
    reason: Option<ConfigReason>,
    resource: Option<ConfigResource>,
}

impl LogEvent {
    fn describe(self) -> Described {
        use LogLevel::{Debug, Error, Warn};
        let plain = |level, module, code| Described {
            level,
            module,
            code,
            reason: None,
            resource: None,
        };
        let failed = |level, module, code, failure: ConfigFailure| Described {
            level,
            module,
            code,
            reason: Some(failure.reason),
            resource: Some(failure.resource),
        };
        match self {
            Self::ControlConnected => plain(Debug, "connection", "control_connected"),
            Self::ControlConnectFailed => plain(Warn, "connection", "control_connect_failed"),
            Self::ControlConnectionLost => plain(Warn, "connection", "control_connection_lost"),
            Self::ControlHeartbeatTimeout => plain(Warn, "connection", "control_heartbeat_timeout"),
            Self::ConfigApplied => plain(Debug, "config", "applied"),
            Self::ConfigFailed(failure) => match (failure.stage, failure.reason) {
                (
                    ConfigStage::Fetch,
                    ConfigReason::Network | ConfigReason::Timeout | ConfigReason::Tls,
                ) => failed(Warn, "network", "request_failed", failure),
                (ConfigStage::Fetch, _) => failed(Error, "config", "fetch_failed", failure),
                (ConfigStage::Verify, _) => failed(Error, "config", "verify_failed", failure),
                (ConfigStage::Apply, _) => failed(Error, "config", "apply_failed", failure),
                (ConfigStage::Store, _) => failed(Error, "config", "store_failed", failure),
            },
            Self::TunnelState(TunnelState::Error) => plain(Error, "tunnel", "runtime_error"),
            Self::TunnelState(state) => plain(
                Debug,
                "tunnel",
                match state {
                    TunnelState::Connecting => "state_connecting",
                    TunnelState::Connected => "state_connected",
                    TunnelState::Disconnecting => "state_disconnecting",
                    TunnelState::Disconnected | TunnelState::Error => "state_disconnected",
                },
            ),
            Self::TunnelStartFailed(failure) => failed(Error, "tunnel", "start_failed", failure),
            Self::TunnelConfigExpired => plain(Error, "tunnel", "config_expired"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    /// Unix milliseconds of the first occurrence.
    pub at: u64,
    pub level: LogLevel,
    pub module: &'static str,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<LogReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ConfigResource>,
    /// Set only on node health warnings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum LogReason {
    Config(ConfigReason),
    Health(HealthReason),
}

/// Why the engine's own health checks consider a node or group down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthReason {
    CheckFailed,
    MarkedDown,
}

#[derive(Debug, Default)]
struct Inner {
    /// Auth session the buffer and debug window belong to.
    scope: u64,
    entries: VecDeque<LogEntry>,
    /// Monotonic and wall-clock deadlines: either passing ends debug, so device sleep
    /// (which pauses the monotonic clock) cannot stretch the window.
    debug_until: Option<(Instant, u64)>,
    /// Nodes `(false, name)` and groups `(true, name)` already reported as down.
    unhealthy: HashSet<(bool, String)>,
    /// Configuration revision `unhealthy` was read from.
    health_revision: u64,
    health_read_at: Option<u64>,
    /// The read whose result may still be recorded.
    health_read: Option<HealthRead>,
}

impl Inner {
    fn enter(&mut self, scope: u64) {
        if self.scope != scope {
            *self = Self {
                scope,
                ..Self::default()
            };
        }
    }

    fn push(&mut self, entry: LogEntry) {
        if self.entries.len() >= MAX_BUFFERED_LOGS {
            let victim = self
                .entries
                .iter()
                .position(|e| e.level == LogLevel::Debug)
                .unwrap_or(0);
            self.entries.remove(victim);
        }
        self.entries.push_back(entry);
    }
}

/// Thread-safe buffer. `scope` isolates auth sessions: a new value discards everything held, so
/// one account's events are never uploaded under another.
#[derive(Debug, Default)]
pub struct RuntimeLog(Mutex<Inner>);

impl RuntimeLog {
    pub fn record(&self, scope: u64, now_ms: u64, event: LogEvent) {
        let Ok(mut inner) = self.0.lock() else {
            return;
        };
        inner.enter(scope);
        let d = event.describe();
        if d.level == LogLevel::Debug
            && !inner
                .debug_until
                .is_some_and(|(at, wall)| Instant::now() < at && now_ms < wall)
        {
            return;
        }
        if let Some(existing) = inner.entries.iter_mut().rev().find(|e| {
            e.level == d.level
                && e.module == d.module
                && e.code == d.code
                && e.reason == d.reason.map(LogReason::Config)
                && e.resource == d.resource
                && now_ms.saturating_sub(e.at) <= DEDUP_WINDOW_MS
        }) {
            existing.count = existing.count.saturating_add(1);
            return;
        }
        inner.push(LogEntry {
            at: now_ms,
            level: d.level,
            module: d.module,
            code: d.code,
            reason: d.reason.map(LogReason::Config),
            resource: d.resource,
            node: None,
            group: None,
            count: 1,
        });
    }

    /// Whether the recorded node health should be read again; `Some` starts the interval.
    pub fn health_due(&self, scope: u64, now_ms: u64) -> Option<HealthRead> {
        let Ok(mut inner) = self.0.lock() else {
            return None;
        };
        inner.enter(scope);
        let due = inner
            .health_read_at
            .is_none_or(|at| now_ms.abs_diff(at) >= HEALTH_READ_INTERVAL_MS);
        if !due {
            return None;
        }
        inner.health_read_at = Some(now_ms);
        inner.health_read = Some(HealthRead(HEALTH_READ_ID.fetch_add(1, Ordering::Relaxed)));
        inner.health_read
    }

    /// Warn once for each node or group that the rows of a `health` probe show as down, and
    /// again only after it has been seen healthy. A row without a measurement, or one left out
    /// of the result, says nothing either way.
    ///
    /// A result is dropped when `read` is no longer the latest: the log was cleared, the scope
    /// changed, or a newer read started. A new `revision` may reuse a name for another node,
    /// so what was reported under the previous one is forgotten.
    pub fn record_health(&self, read: HealthRead, revision: u64, now_ms: u64, rows: Vec<ProbeRow>) {
        let Ok(mut inner) = self.0.lock() else {
            return;
        };
        if inner.health_read != Some(read) {
            return;
        }
        inner.health_read = None;
        if inner.health_revision != revision {
            inner.health_revision = revision;
            inner.unhealthy.clear();
        }
        let complete = !rows
            .iter()
            .any(|row| row.reason.as_deref() == Some("truncated"));
        let mut rows: Vec<ProbeRow> = rows.into_iter().map(ProbeRow::sanitize).collect();
        // Groups first: they matter most when only some warnings fit.
        rows.sort_by_key(|row| row.group.is_none());
        let mut present = HashSet::new();
        let mut warned = 0;
        for row in rows {
            let is_group = row.group.is_some();
            let Some(name) = row.group.as_ref().or(row.node.as_ref()) else {
                continue;
            };
            let key = (is_group, name.clone());
            present.insert(key.clone());
            if row.ok {
                inner.unhealthy.remove(&key);
                continue;
            }
            let reason = match row.reason.as_deref() {
                Some("check_failed") => HealthReason::CheckFailed,
                Some("marked_down") => HealthReason::MarkedDown,
                _ => continue,
            };
            // A full buffer keeps its faults; the warning is retried on a later read.
            if inner.unhealthy.contains(&key)
                || warned >= MAX_HEALTH_WARNINGS
                || inner.entries.len() >= MAX_BUFFERED_LOGS
            {
                continue;
            }
            warned += 1;
            inner.unhealthy.insert(key);
            inner.push(LogEntry {
                at: now_ms,
                level: LogLevel::Warn,
                module: "network",
                code: if is_group {
                    "group_unhealthy"
                } else {
                    "node_unhealthy"
                },
                reason: Some(LogReason::Health(reason)),
                resource: None,
                node: row.node,
                group: row.group,
                count: 1,
            });
        }
        // Forget what left the configuration.
        if complete {
            inner.unhealthy.retain(|key| present.contains(key));
        }
    }

    /// Open (or with `0` close) the debug window, clamped to [`MAX_DEBUG_MS`].
    pub fn set_debug(&self, scope: u64, now_ms: u64, duration_ms: u64) {
        let Ok(mut inner) = self.0.lock() else {
            return;
        };
        inner.enter(scope);
        let ms = duration_ms.min(MAX_DEBUG_MS);
        inner.debug_until = (ms > 0).then(|| {
            (
                Instant::now() + Duration::from_millis(ms),
                now_ms.saturating_add(ms),
            )
        });
    }

    /// Remove and return the oldest batch. Hand it back with [`Self::restore`] if unsent.
    pub fn take_batch(&self, scope: u64) -> Vec<LogEntry> {
        let Ok(mut inner) = self.0.lock() else {
            return Vec::new();
        };
        inner.enter(scope);
        let n = inner.entries.len().min(MAX_LOG_BATCH);
        inner.entries.drain(..n).collect()
    }

    pub fn restore(&self, scope: u64, batch: Vec<LogEntry>) {
        let Ok(mut inner) = self.0.lock() else {
            return;
        };
        if inner.scope != scope {
            return;
        }
        for entry in batch.into_iter().rev() {
            if inner.entries.len() >= MAX_BUFFERED_LOGS {
                break;
            }
            inner.entries.push_front(entry);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.0.lock() {
            *inner = Inner::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(batch: &[LogEntry]) -> Vec<&str> {
        batch.iter().map(|e| e.code).collect()
    }

    #[test]
    fn debug_is_dropped_unless_window_open_and_window_is_capped() {
        let log = RuntimeLog::default();
        log.record(1, 1_000, LogEvent::ControlConnected);
        assert!(log.take_batch(1).is_empty());

        log.set_debug(1, 1_000, u64::MAX);
        log.record(1, 2_000, LogEvent::ControlConnected);
        log.record(1, 1_000 + MAX_DEBUG_MS, LogEvent::ConfigApplied);
        assert_eq!(codes(&log.take_batch(1)), ["control_connected"]);

        log.set_debug(1, 3_000, 0);
        log.record(1, 3_000, LogEvent::ControlConnected);
        assert!(log.take_batch(1).is_empty());
    }

    #[test]
    fn repeats_merge_within_a_minute_and_buffer_is_bounded() {
        let log = RuntimeLog::default();
        for at in [0, 10, DEDUP_WINDOW_MS, DEDUP_WINDOW_MS + 1] {
            log.record(1, at, LogEvent::ControlConnectFailed);
        }
        let batch = log.take_batch(1);
        assert_eq!(batch.iter().map(|e| e.count).collect::<Vec<_>>(), [3, 1]);

        for i in 0..(MAX_BUFFERED_LOGS as u64 * 2) {
            log.record(1, i * (DEDUP_WINDOW_MS + 1), LogEvent::ControlConnectFailed);
        }
        let mut total = 0;
        loop {
            let batch = log.take_batch(1);
            if batch.is_empty() {
                break;
            }
            assert!(batch.len() <= MAX_LOG_BATCH);
            total += batch.len();
        }
        assert_eq!(total, MAX_BUFFERED_LOGS);
    }

    #[test]
    fn a_new_session_discards_entries_debug_and_stale_restores() {
        let log = RuntimeLog::default();
        log.set_debug(1, 0, MAX_DEBUG_MS);
        log.record(1, 0, LogEvent::ControlConnectFailed);
        let unsent = log.take_batch(1);
        log.record(2, 1, LogEvent::ControlConnected);
        log.restore(1, unsent);
        assert!(log.take_batch(2).is_empty());
    }

    fn row(group: Option<&str>, node: &str, reason: Option<&str>) -> ProbeRow {
        ProbeRow {
            node: Some(node.to_owned()),
            group: group.map(str::to_owned),
            ok: reason.is_none(),
            reason: reason.map(str::to_owned),
            ..ProbeRow::default()
        }
    }

    fn drain(log: &RuntimeLog, scope: u64) -> Vec<LogEntry> {
        std::iter::from_fn(|| Some(log.take_batch(scope)).filter(|b| !b.is_empty()))
            .flatten()
            .collect()
    }

    /// A due read and its result, one interval after the previous one.
    fn read(log: &RuntimeLog, scope: u64, revision: u64, at: u64, rows: Vec<ProbeRow>) {
        let due = log.health_due(scope, at * HEALTH_READ_INTERVAL_MS).unwrap();
        log.record_health(due, revision, at, rows);
    }

    #[test]
    fn health_warns_once_per_outage_and_again_after_recovery() {
        let log = RuntimeLog::default();
        let down = || {
            vec![
                row(None, "HK 1", Some("check_failed")),
                row(Some("Auto"), "HK 1", Some("marked_down")),
                row(None, "new", Some("not_measured")),
            ]
        };
        read(&log, 1, 1, 5, down());
        let batch = drain(&log, 1);
        assert_eq!(
            serde_json::to_string(&batch).unwrap(),
            r#"[{"at":5,"level":"warn","module":"network","code":"group_unhealthy","reason":"marked_down","node":"HK 1","group":"Auto","count":1},{"at":5,"level":"warn","module":"network","code":"node_unhealthy","reason":"check_failed","node":"HK 1","count":1}]"#
        );

        // Still down, unmeasured, or cut from a truncated result: nothing new.
        read(&log, 1, 1, 6, down());
        read(&log, 1, 1, 7, vec![row(None, "HK 1", Some("not_measured"))]);
        read(&log, 1, 1, 8, vec![row(None, "", Some("truncated"))]);
        read(&log, 1, 1, 9, down());
        // The group was left out of the complete result at 7, so it counts as new.
        assert_eq!(drain(&log, 1).len(), 1);

        read(&log, 1, 1, 10, vec![row(None, "HK 1", None)]);
        read(
            &log,
            1,
            1,
            11,
            vec![row(None, "HK 1", Some("check_failed"))],
        );
        assert_eq!(codes(&drain(&log, 1)), ["node_unhealthy"]);

        // Another account starts from nothing.
        read(
            &log,
            2,
            1,
            12,
            vec![row(None, "HK 1", Some("check_failed"))],
        );
        assert_eq!(drain(&log, 2).len(), 1);
    }

    #[test]
    fn a_widespread_outage_is_paced_and_never_evicts_faults() {
        let log = RuntimeLog::default();
        let down = || {
            (0..40)
                .map(|i| row(None, &format!("n{i}"), Some("check_failed")))
                .collect::<Vec<_>>()
        };
        for (at, expected) in [MAX_HEALTH_WARNINGS, MAX_HEALTH_WARNINGS, 8, 0]
            .into_iter()
            .enumerate()
        {
            read(&log, 1, 1, at as u64, down());
            assert_eq!(drain(&log, 1).len(), expected);
        }

        for i in 0..MAX_BUFFERED_LOGS as u64 {
            log.record(2, i * (DEDUP_WINDOW_MS + 1), LogEvent::ControlConnectFailed);
        }
        read(&log, 2, 1, 0, down());
        let kept = drain(&log, 2);
        assert!(kept.iter().all(|e| e.code == "control_connect_failed"));
        read(&log, 2, 1, 1, down());
        assert_eq!(drain(&log, 2).len(), MAX_HEALTH_WARNINGS);
    }

    #[test]
    fn health_reads_are_spaced() {
        let log = RuntimeLog::default();
        let due = |scope, at| log.health_due(scope, at).is_some();
        assert!(due(1, 1_000));
        assert!(!due(1, 1_000 + HEALTH_READ_INTERVAL_MS - 1));
        assert!(due(1, 1_000 + HEALTH_READ_INTERVAL_MS));
        assert!(due(2, 1_000 + HEALTH_READ_INTERVAL_MS));
    }

    #[test]
    fn a_late_health_result_never_reaches_another_session_or_read() {
        let log = RuntimeLog::default();
        let down = || vec![row(None, "HK 1", Some("check_failed"))];

        // Another account, then a restart of the same scope, as the iOS extension does.
        let old = log.health_due(1, 0).unwrap();
        let new = log.health_due(2, 0).unwrap();
        log.record_health(old, 1, 1, down());
        assert!(drain(&log, 2).is_empty());
        log.clear();
        log.record_health(new, 1, 2, down());
        assert!(drain(&log, 2).is_empty());

        // A read that hung past the interval cannot undo the one that followed it.
        let slow = log.health_due(2, 0).unwrap();
        let next = log.health_due(2, HEALTH_READ_INTERVAL_MS).unwrap();
        log.record_health(next, 1, 3, down());
        log.record_health(slow, 1, 4, vec![row(None, "HK 1", None)]);
        read(&log, 2, 1, 2, down());
        assert_eq!(drain(&log, 2).len(), 1);
    }

    #[test]
    fn a_new_revision_reports_a_reused_name_again_once() {
        let log = RuntimeLog::default();
        let down = || vec![row(None, "HK 1", Some("check_failed"))];
        for (at, revision, expected) in [(0, 1, 1), (1, 1, 0), (2, 2, 1), (3, 2, 0)] {
            read(&log, 1, revision, at, down());
            assert_eq!(drain(&log, 1).len(), expected, "read {at}");
        }
    }

    #[test]
    fn wire_form_carries_only_closed_values() {
        let log = RuntimeLog::default();
        log.record(
            1,
            5,
            LogEvent::ConfigFailed(ConfigFailure::classify(
                ConfigStage::Fetch,
                "connection timed out for https://secret.example/token=abc",
            )),
        );
        assert_eq!(
            serde_json::to_string(&log.take_batch(1)[0]).unwrap(),
            r#"{"at":5,"level":"warn","module":"network","code":"request_failed","reason":"timeout","resource":"config","count":1}"#
        );
    }
}
