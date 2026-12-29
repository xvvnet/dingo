//! SQLite storage for structured client fault logs: 7-day retention, merged repeats and
//! per-device and global row caps.

use anyhow::Context;
use rusqlite::{params, params_from_iter, types::Value, Connection};

use super::{Store, StoreError};

pub const RUNTIME_LOG_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Repeats within this long of a stored row's first occurrence only raise its `count`.
pub const RUNTIME_LOG_DEDUP_WINDOW_MS: i64 = 60 * 1000;
pub const MAX_RUNTIME_LOGS_PER_DEVICE: i64 = 1_000;
pub const MAX_RUNTIME_LOGS_TOTAL: i64 = 100_000;
/// Failed or timed-out connections merge for this long after the representative one.
pub const FLOW_LOG_MERGE_WINDOW_MS: i64 = 5 * 60 * 1000;
/// Connection fault rows have their own caps, so heavy traffic cannot push client logs out.
pub const MAX_FLOW_LOGS_PER_DEVICE: i64 = 200;
pub const MAX_FLOW_LOGS_TOTAL: i64 = 20_000;
/// Matches the caps' `code IN` lists below. Clients cannot upload these codes.
const FLOW_FAILED: &str = "flow_failed";
const FLOW_TIMEOUT: &str = "flow_timeout";
/// A connection time this far ahead of the server clock is replaced by the receive time.
const MAX_FLOW_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

pub(super) const SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS runtime_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        at_ms INTEGER NOT NULL,
        level TEXT NOT NULL,
        module TEXT NOT NULL,
        code TEXT NOT NULL,
        connection_id TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL DEFAULT '',
        resource TEXT NOT NULL DEFAULT '',
        count INTEGER NOT NULL,
        stage TEXT NOT NULL DEFAULT '',
        session_id INTEGER NOT NULL DEFAULT 0,
        config_revision INTEGER NOT NULL DEFAULT 0,
        node TEXT NOT NULL DEFAULT '',
        proxy_group TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_runtime_logs_device
        ON runtime_logs(user_id, device_id, at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_runtime_logs_at
        ON runtime_logs(at_ms DESC);";

/// Columns added after the table first shipped to integration databases.
pub(super) fn migrate(conn: &Connection) -> anyhow::Result<()> {
    let existing = conn
        .prepare("PRAGMA table_info(runtime_logs)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (column, definition) in [
        ("stage", "TEXT NOT NULL DEFAULT ''"),
        ("session_id", "INTEGER NOT NULL DEFAULT 0"),
        ("config_revision", "INTEGER NOT NULL DEFAULT 0"),
        ("node", "TEXT NOT NULL DEFAULT ''"),
        ("proxy_group", "TEXT NOT NULL DEFAULT ''"),
    ] {
        if !existing.iter().any(|name| name == column) {
            conn.execute_batch(&format!(
                "ALTER TABLE runtime_logs ADD COLUMN {column} {definition}"
            ))
            .with_context(|| format!("failed to add column runtime_logs.{column}"))?;
        }
    }
    Ok(())
}

/// Who uploaded a diagnostics batch, as far as the server knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticsOrigin {
    pub session_id: i64,
    /// Revision the session last reported when the batch arrived; `0` if unknown.
    pub config_revision: u64,
}

/// A newly stored failed or timed-out connection sample, already validated.
#[derive(Debug)]
pub(super) struct FlowFailure<'a> {
    pub connection_id: &'a str,
    pub ended_at_ms: i64,
    pub timed_out: bool,
    pub stage: Option<&'a str>,
    pub reason: Option<&'a str>,
}

/// Record connection faults in the caller's transaction. Failures sharing user, device, session,
/// configuration revision, outcome, stage and reason merge into one row, which keeps the first
/// connection's id and time so both always describe the same stored sample.
pub(super) fn record_flow_failures(
    conn: &Connection,
    user_id: i64,
    device_id: &str,
    origin: DiagnosticsOrigin,
    failures: &[FlowFailure<'_>],
    now: i64,
) -> Result<(), StoreError> {
    let revision = i64::try_from(origin.config_revision).unwrap_or(0);
    let mut recorded = false;
    for f in failures {
        if f.ended_at_ms < now.saturating_sub(RUNTIME_LOG_RETENTION_MS) {
            continue;
        }
        let at_ms = if f.ended_at_ms > now.saturating_add(MAX_FLOW_CLOCK_SKEW_MS) {
            now
        } else {
            f.ended_at_ms
        };
        let (code, fallback) = if f.timed_out {
            (FLOW_TIMEOUT, "timeout")
        } else {
            (FLOW_FAILED, "unknown")
        };
        let key = params![
            user_id,
            device_id,
            origin.session_id,
            revision,
            code,
            f.stage.unwrap_or(""),
            f.reason.unwrap_or(fallback),
            at_ms,
            f.connection_id,
            FLOW_LOG_MERGE_WINDOW_MS,
        ];
        let merged = db(
            conn.execute(
                "UPDATE runtime_logs SET count = count + 1 WHERE id = (
                     SELECT id FROM runtime_logs
                     WHERE user_id = ?1 AND device_id = ?2 AND session_id = ?3
                       AND config_revision = ?4 AND code = ?5 AND stage = ?6 AND reason = ?7
                       AND at_ms BETWEEN ?8 - ?10 AND ?8 + ?10
                     ORDER BY at_ms DESC LIMIT 1)",
                key,
            ),
            "failed to merge connection fault",
        )?;
        if merged == 0 {
            db(
                conn.execute(
                    "INSERT INTO runtime_logs (user_id, device_id, session_id, config_revision,
                         code, stage, reason, at_ms, connection_id, level, module, count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'warn', 'connection', 1)",
                    &key[..9],
                ),
                "failed to insert connection fault",
            )?;
        }
        recorded = true;
    }
    if !recorded {
        return Ok(());
    }
    db(
        conn.execute(
            "DELETE FROM runtime_logs WHERE id IN (
                 SELECT id FROM runtime_logs
                 WHERE user_id = ?1 AND device_id = ?2
                   AND code IN ('flow_failed', 'flow_timeout')
                 ORDER BY at_ms DESC, id DESC LIMIT -1 OFFSET ?3)",
            params![user_id, device_id, MAX_FLOW_LOGS_PER_DEVICE],
        ),
        "failed to cap device connection faults",
    )?;
    db(
        conn.execute(
            "DELETE FROM runtime_logs WHERE id IN (
                 SELECT id FROM runtime_logs WHERE code IN ('flow_failed', 'flow_timeout')
                 ORDER BY at_ms DESC, id DESC LIMIT -1 OFFSET ?1)",
            [MAX_FLOW_LOGS_TOTAL],
        ),
        "failed to cap connection faults",
    )?;
    prune(conn, now)?;
    cap(conn, user_id, device_id)
}

fn cap(conn: &Connection, user_id: i64, device_id: &str) -> Result<(), StoreError> {
    db(
        conn.execute(
            "DELETE FROM runtime_logs WHERE id IN (
                 SELECT id FROM runtime_logs WHERE user_id = ?1 AND device_id = ?2
                 ORDER BY at_ms DESC, id DESC LIMIT -1 OFFSET ?3)",
            params![user_id, device_id, MAX_RUNTIME_LOGS_PER_DEVICE],
        ),
        "failed to cap device runtime logs",
    )?;
    db(
        conn.execute(
            "DELETE FROM runtime_logs WHERE id IN (
                 SELECT id FROM runtime_logs ORDER BY at_ms DESC, id DESC
                 LIMIT -1 OFFSET ?1)",
            [MAX_RUNTIME_LOGS_TOTAL],
        ),
        "failed to cap runtime logs",
    )?;
    Ok(())
}

/// An already validated entry: every string comes from a server allowlist or is a UUID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLogInput {
    pub at_ms: i64,
    pub level: &'static str,
    pub module: &'static str,
    pub code: &'static str,
    pub connection_id: Option<String>,
    pub reason: Option<&'static str>,
    pub resource: Option<&'static str>,
    pub node: Option<String>,
    pub group: Option<String>,
    pub count: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeLogQuery {
    pub email: Option<String>,
    pub device_id: Option<String>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub level: Option<String>,
    pub module: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLogRow {
    pub email: String,
    pub device_id: String,
    pub at_ms: i64,
    pub level: String,
    pub module: String,
    pub code: String,
    pub connection_id: Option<String>,
    pub reason: Option<String>,
    pub resource: Option<String>,
    pub node: Option<String>,
    pub group: Option<String>,
    pub count: i64,
    pub stage: Option<String>,
    pub config_revision: Option<i64>,
}

fn db<T>(result: rusqlite::Result<T>, what: &'static str) -> Result<T, StoreError> {
    result.context(what).map_err(StoreError::Database)
}

fn prune(conn: &Connection, now: i64) -> Result<usize, StoreError> {
    db(
        conn.execute(
            "DELETE FROM runtime_logs WHERE at_ms < ?1",
            [now.saturating_sub(RUNTIME_LOG_RETENTION_MS)],
        ),
        "failed to prune runtime logs",
    )
}

impl Store {
    pub fn prune_expired_runtime_logs(&self, now: i64) -> Result<usize, StoreError> {
        prune(&*self.lock_conn()?, now)
    }

    pub fn record_runtime_logs(
        &self,
        user_id: i64,
        device_id: &str,
        entries: &[RuntimeLogInput],
        now: i64,
    ) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = db(conn.transaction(), "failed to begin runtime log write")?;
        prune(&tx, now)?;
        for e in entries {
            let connection_id = e.connection_id.as_deref().unwrap_or("");
            let key = params![
                user_id,
                device_id,
                e.level,
                e.module,
                e.code,
                connection_id,
                e.reason.unwrap_or(""),
                e.resource.unwrap_or(""),
                e.at_ms,
                e.count,
                RUNTIME_LOG_DEDUP_WINDOW_MS,
                e.node.as_deref().unwrap_or(""),
                e.group.as_deref().unwrap_or(""),
            ];
            let merged = db(
                tx.execute(
                    "UPDATE runtime_logs SET count = count + ?10 WHERE id = (
                         SELECT id FROM runtime_logs
                         WHERE user_id = ?1 AND device_id = ?2 AND level = ?3 AND module = ?4
                           AND code = ?5 AND connection_id = ?6 AND reason = ?7
                           AND resource = ?8 AND node = ?12 AND proxy_group = ?13
                           AND at_ms BETWEEN ?9 - ?11 AND ?9 + ?11
                         ORDER BY at_ms DESC LIMIT 1)",
                    key,
                ),
                "failed to merge runtime log",
            )?;
            if merged == 0 {
                db(
                    tx.execute(
                        "INSERT INTO runtime_logs (user_id, device_id, level, module, code,
                             connection_id, reason, resource, at_ms, count, node, proxy_group)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?12, ?13)",
                        // The merge window, ?11, is not stored.
                        key,
                    ),
                    "failed to insert runtime log",
                )?;
            }
        }
        cap(&tx, user_id, device_id)?;
        db(tx.commit(), "failed to commit runtime logs")
    }

    /// Newest first. Returns the unpaged total and the requested page.
    pub fn list_runtime_logs(
        &self,
        query: &RuntimeLogQuery,
        now: i64,
    ) -> Result<(u64, Vec<RuntimeLogRow>), StoreError> {
        let mut filter = String::from(
            " FROM runtime_logs l JOIN users u ON u.id = l.user_id WHERE l.at_ms >= ?",
        );
        let mut args = vec![Value::Integer(now.saturating_sub(RUNTIME_LOG_RETENTION_MS))];
        let text = |v: &Option<String>| v.clone().map(Value::Text);
        for (clause, value) in [
            (" AND u.email = ?", text(&query.email)),
            (" AND l.device_id = ?", text(&query.device_id)),
            (" AND l.at_ms >= ?", query.from_ms.map(Value::Integer)),
            (" AND l.at_ms <= ?", query.to_ms.map(Value::Integer)),
            (" AND l.level = ?", text(&query.level)),
            (" AND l.module = ?", text(&query.module)),
        ] {
            if let Some(value) = value {
                filter.push_str(clause);
                args.push(value);
            }
        }

        let mut reader = self.lock_reader()?;
        // One snapshot, so the total and the page agree.
        let conn = db(reader.transaction(), "failed to begin runtime log read")?;
        let total: i64 = db(
            conn.query_row(
                &format!("SELECT COUNT(*){filter}"),
                params_from_iter(args.iter()),
                |row| row.get(0),
            ),
            "failed to count runtime logs",
        )?;
        args.push(Value::Integer(
            i64::try_from(query.limit).unwrap_or(i64::MAX),
        ));
        args.push(Value::Integer(
            i64::try_from(query.offset).unwrap_or(i64::MAX),
        ));
        let mut stmt = db(
            conn.prepare(&format!(
                "SELECT u.email, l.device_id, l.at_ms, l.level, l.module, l.code,
                        l.connection_id, l.reason, l.resource, l.count, l.stage,
                        l.config_revision, l.node, l.proxy_group{filter}
                 ORDER BY l.at_ms DESC, l.id DESC LIMIT ? OFFSET ?"
            )),
            "failed to prepare runtime log query",
        )?;
        let optional = |s: String| (!s.is_empty()).then_some(s);
        let rows = db(
            stmt.query_map(params_from_iter(args.iter()), |row| {
                Ok(RuntimeLogRow {
                    email: row.get(0)?,
                    device_id: row.get(1)?,
                    at_ms: row.get(2)?,
                    level: row.get(3)?,
                    module: row.get(4)?,
                    code: row.get(5)?,
                    connection_id: optional(row.get(6)?),
                    reason: optional(row.get(7)?),
                    resource: optional(row.get(8)?),
                    count: row.get(9)?,
                    stage: optional(row.get(10)?),
                    config_revision: Some(row.get::<_, i64>(11)?).filter(|&r| r > 0),
                    node: optional(row.get(12)?),
                    group: optional(row.get(13)?),
                })
            })
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>),
            "failed to read runtime logs",
        )?;
        Ok((u64::try_from(total).unwrap_or(0), rows))
    }
}
