//! Bounded in-memory buffer of structured Dingo fault events, uploaded over `/v1/events`.
//!
//! Privacy is structural: an entry holds only closed enum values, a timestamp and a count, so
//! raw errors, system logs, credentials, configuration and payloads cannot be represented.
//! Nothing is written to disk. Warnings and errors are always kept; debug events only while an
//! administrator's debug window is open (at most [`MAX_DEBUG_MS`]).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::types::{ConfigFailure, ConfigReason, ConfigResource, ConfigStage, TunnelState};

/// Buffered entries awaiting upload.
pub const MAX_BUFFERED_LOGS: usize = 128;
/// Entries per `logs` WebSocket message.
pub const MAX_LOG_BATCH: usize = 32;
/// Longest debug window a server can open.
pub const MAX_DEBUG_MS: u64 = 10 * 60 * 1000;
/// Repeats within this long of the first occurrence only raise `count`.
const DEDUP_WINDOW_MS: u64 = 60 * 1000;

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
    pub reason: Option<ConfigReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ConfigResource>,
    pub count: u32,
}

#[derive(Debug, Default)]
struct Inner {
    /// Auth session the buffer and debug window belong to.
    scope: u64,
    entries: VecDeque<LogEntry>,
    /// Monotonic and wall-clock deadlines: either passing ends debug, so device sleep
    /// (which pauses the monotonic clock) cannot stretch the window.
    debug_until: Option<(Instant, u64)>,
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
                && e.reason == d.reason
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
            reason: d.reason,
            resource: d.resource,
            count: 1,
        });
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
