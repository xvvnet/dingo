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
        count INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_runtime_logs_device
        ON runtime_logs(user_id, device_id, at_ms DESC);
    CREATE INDEX IF NOT EXISTS idx_runtime_logs_at
        ON runtime_logs(at_ms DESC);";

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
    pub count: i64,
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
            ];
            let merged = db(
                tx.execute(
                    "UPDATE runtime_logs SET count = count + ?10 WHERE id = (
                         SELECT id FROM runtime_logs
                         WHERE user_id = ?1 AND device_id = ?2 AND level = ?3 AND module = ?4
                           AND code = ?5 AND connection_id = ?6 AND reason = ?7
                           AND resource = ?8 AND at_ms BETWEEN ?9 - ?11 AND ?9 + ?11
                         ORDER BY at_ms DESC LIMIT 1)",
                    key,
                ),
                "failed to merge runtime log",
            )?;
            if merged == 0 {
                db(
                    tx.execute(
                        "INSERT INTO runtime_logs (user_id, device_id, level, module, code,
                             connection_id, reason, resource, at_ms, count)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        &key[..10],
                    ),
                    "failed to insert runtime log",
                )?;
            }
        }
        db(
            tx.execute(
                "DELETE FROM runtime_logs WHERE id IN (
                     SELECT id FROM runtime_logs WHERE user_id = ?1 AND device_id = ?2
                     ORDER BY at_ms DESC, id DESC LIMIT -1 OFFSET ?3)",
                params![user_id, device_id, MAX_RUNTIME_LOGS_PER_DEVICE],
            ),
            "failed to cap device runtime logs",
        )?;
        db(
            tx.execute(
                "DELETE FROM runtime_logs WHERE id IN (
                     SELECT id FROM runtime_logs ORDER BY at_ms DESC, id DESC
                     LIMIT -1 OFFSET ?1)",
                [MAX_RUNTIME_LOGS_TOTAL],
            ),
            "failed to cap runtime logs",
        )?;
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

        let conn = self.lock_conn()?;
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
                        l.connection_id, l.reason, l.resource, l.count{filter}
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
                })
            })
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>),
            "failed to read runtime logs",
        )?;
        Ok((u64::try_from(total).unwrap_or(0), rows))
    }
}
