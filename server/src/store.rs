use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use rusqlite::{
    params, params_from_iter, types::Value, Connection, Error as SqliteError, ErrorCode,
    OptionalExtension, ToSql, Transaction, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::ensure_private_dir;
use crate::flow_detail::{
    effective_route, outbound_matches, sanitize_proxy_protocol, EffectiveRoute, FlowDetail,
    APP_PROTOCOLS, REASONS, STAGES,
};

mod compaction;
mod runtime_logs;
#[cfg(test)]
mod tests;
use runtime_logs::FlowFailure;
pub use runtime_logs::{
    DiagnosticsOrigin, FLOW_LOG_MERGE_WINDOW_MS, MAX_FLOW_LOGS_PER_DEVICE, MAX_FLOW_LOGS_TOTAL,
    RuntimeLogInput, RuntimeLogQuery, RuntimeLogRow, MAX_RUNTIME_LOGS_PER_DEVICE,
    RUNTIME_LOG_RETENTION_MS,
};
pub use compaction::{
    ReportCompactionStats, REPORT_COMPACTION_BATCH_SIZE, REPORT_COMPACTION_MAX_ROWS_PER_RUN,
    REPORT_DAY_BUCKET_MS, REPORT_DEDUP_RETENTION_MS, REPORT_HOUR_BUCKET_MS,
    REPORT_HOUR_RETENTION_MS, REPORT_MINUTE_BUCKET_MS, REPORT_MINUTE_RETENTION_MS,
    REPORT_RAW_RETENTION_MS,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const DB_FILENAME: &str = "dingo.db";
pub const SIGNING_KEY_FILENAME: &str = "signing.key";
pub const MAX_DIAGNOSTIC_BATCH: usize = 32;
pub const MAX_DIAGNOSTIC_ROUTE_HOPS: usize = 16;
pub const MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS: usize = 128;
pub const MAX_DIAGNOSTIC_LABEL_CHARS: usize = MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS;
pub const DIAGNOSTICS_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const MAX_DEVICE_INFO_NAME_CHARS: usize = 128;
pub const MAX_DEVICE_INFO_MODEL_CHARS: usize = 128;
pub const MAX_DEVICE_INFO_FIELD_CHARS: usize = 64;
const SCHEMA_VERSION: i64 = 3;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("user already exists: {0}")]
    UserAlreadyExists(String),
    #[error("user not found: {0}")]
    UserNotFound(String),
    #[error("profile not found for user: {0}")]
    ProfileNotFound(String),
    #[error("draft version conflict (current version is {current_version})")]
    DraftConflict { current_version: u64 },
    #[error("report id already belongs to another device or account")]
    ReportConflict,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("database error: {0}")]
    Database(#[from] anyhow::Error),
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: i64,
    pub email: String,
    pub password_hash: String,
    pub disabled: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct UserSummary {
    pub id: i64,
    pub email: String,
    pub disabled: bool,
    pub profile_revision: Option<u64>,
    pub active_devices: i64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct ProfileRecord {
    pub user_id: i64,
    pub email: String,
    pub revision: u64,
    pub yaml: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session_id: i64,
    pub user_id: i64,
    pub email: String,
    pub device_id: String,
}

#[derive(Debug, Clone)]
pub struct DeviceSessionInfo {
    pub session_id: i64,
    pub email: String,
    pub device_id: String,
    pub created_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ReportInput {
    pub report_id: String,
    pub user_id: i64,
    pub device_id: String,
    pub revision: u64,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportInsertOutcome {
    Inserted,
    Duplicate,
}

#[derive(Debug, Clone)]
pub struct ReportRecord {
    pub report_id: String,
    pub email: String,
    pub device_id: String,
    pub revision: u64,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub received_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct ReportAggregateRow {
    pub email: String,
    pub device_id: String,
    pub report_count: i64,
    pub total_uploaded_bytes: u64,
    pub total_downloaded_bytes: u64,
    pub first_started_at_ms: i64,
    pub last_ended_at_ms: i64,
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticConnectionInput {
    pub sample_id: String,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub domain: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub route: Vec<String>,
    pub rule: Option<String>,
    pub policy: Option<String>,
    pub outbound: Option<String>,
    pub network: Option<String>,
    pub status: Option<String>,
    pub latency_ms: Option<u64>,
    /// Raw client object; only allowlisted fields are stored.
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticsInsertOutcome {
    pub accepted: usize,
    pub duplicates: usize,
}

#[derive(Debug, Clone)]
pub struct DiagnosticConnectionRecord {
    pub sample_id: String,
    pub email: String,
    pub device_id: String,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub domain: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub route: Vec<String>,
    pub received_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
}

impl DeviceInfo {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.model.is_none()
            && self.model_id.is_none()
            && self.os.is_none()
            && self.os_version.is_none()
            && self.arch.is_none()
            && self.app_version.is_none()
    }

    pub fn into_non_empty(self) -> Option<Self> {
        if self.is_empty() {
            None
        } else {
            Some(self)
        }
    }

    pub fn merged_with(&self, incoming: &Self) -> Self {
        Self {
            name: incoming.name.clone().or_else(|| self.name.clone()),
            model: incoming.model.clone().or_else(|| self.model.clone()),
            model_id: incoming.model_id.clone().or_else(|| self.model_id.clone()),
            os: incoming.os.clone().or_else(|| self.os.clone()),
            os_version: incoming
                .os_version
                .clone()
                .or_else(|| self.os_version.clone()),
            arch: incoming.arch.clone().or_else(|| self.arch.clone()),
            app_version: incoming
                .app_version
                .clone()
                .or_else(|| self.app_version.clone()),
        }
    }

    pub fn covers(&self, incoming: &Self) -> bool {
        (incoming.name.is_none() || incoming.name == self.name)
            && (incoming.model.is_none() || incoming.model == self.model)
            && (incoming.model_id.is_none() || incoming.model_id == self.model_id)
            && (incoming.os.is_none() || incoming.os == self.os)
            && (incoming.os_version.is_none() || incoming.os_version == self.os_version)
            && (incoming.arch.is_none() || incoming.arch == self.arch)
            && (incoming.app_version.is_none() || incoming.app_version == self.app_version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceInfoWriteOutcome {
    Updated(DeviceInfo),
    Unchanged(DeviceInfo),
    SessionInactive,
}

#[derive(Debug, Clone)]
pub struct AdminDeviceRow {
    pub email: String,
    pub device_id: String,
    pub created_at_ms: i64,
    pub last_seen_at_ms: Option<i64>,
    pub revoked: bool,
    pub device_info: Option<DeviceInfo>,
}

#[derive(Debug, Clone)]
pub struct StatsQuery {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub bucket_ms: i64,
    pub email: Option<String>,
    pub device_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StatsSeriesPoint {
    pub at_ms: i64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct StatsTopUser {
    pub email: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct StatsTopRoute {
    pub route: String,
    /// No dial confirms the node: `route` is at most the group.
    pub unconfirmed: bool,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub count: i64,
}

#[derive(Debug, Clone)]
pub struct StatsTopDomain {
    pub domain: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub count: i64,
}

#[derive(Debug, Clone)]
pub struct AdminStats {
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub reports: i64,
    pub active_devices: i64,
    pub series: Vec<StatsSeriesPoint>,
    pub top_users: Vec<StatsTopUser>,
    pub top_routes: Vec<StatsTopRoute>,
    pub top_domains: Vec<StatsTopDomain>,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionsQuery {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub email: Option<String>,
    pub device_id: Option<String>,
    pub domain: Option<String>,
    pub route: Option<String>,
    /// One Overview route row, exactly: the JSON `[label, unconfirmed]` it was aggregated under.
    pub route_key: Option<String>,
    pub rule: Option<String>,
    pub policy: Option<String>,
    pub outbound: Option<String>,
    pub network: Option<String>,
    pub status: Option<String>,
    pub stage: Option<String>,
    pub reason: Option<String>,
    pub app_protocol: Option<String>,
    pub proxy_protocol: Option<String>,
    pub port: Option<u16>,
    /// Exact connection id, as returned in each row.
    pub connection_id: Option<String>,
    pub limit: usize,
    pub offset: usize,
    /// `next_cursor` of an earlier page: continue after its last row, whatever arrived since.
    pub cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AdminConnectionRow {
    pub sample_id: String,
    pub email: String,
    pub device_id: String,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub domain: String,
    pub route: Vec<String>,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub rule: Option<String>,
    pub policy: Option<String>,
    pub outbound: Option<String>,
    pub network: Option<String>,
    pub status: Option<String>,
    pub latency_ms: Option<u64>,
    pub detail: Option<FlowDetail>,
}

#[derive(Debug, Clone)]
pub struct AdminConnectionsPage {
    pub total: u64,
    pub connections: Vec<AdminConnectionRow>,
    /// Set when older rows follow this page.
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DraftRecord {
    pub version: u64,
    pub draft_json: String,
    pub updated_at_ms: i64,
}

/// Persisted `last_seen_at_ms` may lag by this much, so polls and uploads rarely write it.
const LAST_SEEN_WRITE_INTERVAL_MS: u64 = 60 * 1000;

#[derive(Clone)]
pub struct Store {
    /// All writes, and the short reads that sign-ins, uploads, WebSockets and `/live` wait on.
    conn: Arc<Mutex<Connection>>,
    /// Admin history reads that may scan. A single connection bounds their number, and WAL keeps
    /// them from blocking `conn`. Never take one lock while holding the other.
    reader: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

impl Store {
    pub fn open_in_dir(data_dir: &Path) -> Result<Self> {
        ensure_private_dir(data_dir)?;
        let db_path = data_dir.join(DB_FILENAME);
        Self::open(&db_path)
    }

    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            ensure_private_dir(parent)?;
        }
        let existed = db_path.exists();
        let mut conn = Connection::open(db_path)
            .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;

        #[cfg(unix)]
        if !existed {
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }

        conn.busy_timeout(Duration::from_secs(5))
            .context("failed to set SQLite busy_timeout")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;",
        )
        .context("failed to configure SQLite pragmas")?;

        init_schema(&mut conn)?;

        // Opened after the migration, so it only ever sees the current schema.
        let reader = Connection::open(db_path)
            .context("failed to open SQLite read connection")?;
        reader
            .busy_timeout(Duration::from_secs(5))
            .context("failed to set SQLite read busy_timeout")?;
        reader
            .execute_batch("PRAGMA query_only = ON;")
            .context("failed to make SQLite read connection read-only")?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            reader: Arc::new(Mutex::new(reader)),
            db_path: db_path.to_path_buf(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Database(anyhow!("database mutex poisoned")))
    }

    fn lock_reader(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.reader
            .lock()
            .map_err(|_| StoreError::Database(anyhow!("database read mutex poisoned")))
    }

    /// Delete diagnostics received before `cutoff`, holding the write connection only for that.
    fn prune_diagnostics(&self, cutoff: i64) -> Result<usize, StoreError> {
        self.lock_conn()?
            .execute(
                "DELETE FROM diagnostic_connections WHERE received_at_ms < ?1",
                params![cutoff],
            )
            .map_err(|e| StoreError::Database(e.into()))
    }

    pub fn create_user(&self, raw_email: &str, password_hash: &str) -> Result<UserRecord, StoreError> {
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let conn = self.lock_conn()?;
        let res = conn.execute(
            "INSERT INTO users (email, password_hash, disabled, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, 0, ?3, ?3)",
            params![email, password_hash, now],
        );
        match res {
            Ok(_) => {
                let id = conn.last_insert_rowid();
                Ok(UserRecord {
                    id,
                    email,
                    password_hash: password_hash.to_string(),
                    disabled: false,
                    created_at_ms: now,
                    updated_at_ms: now,
                })
            }
            Err(SqliteError::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::UserAlreadyExists(email))
            }
            Err(e) => Err(StoreError::Database(e.into())),
        }
    }

    pub fn get_user_by_email(&self, raw_email: &str) -> Result<Option<UserRecord>, StoreError> {
        let email = normalize_email(raw_email)?;
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, email, password_hash, disabled, created_at_ms, updated_at_ms
                 FROM users WHERE email = ?1",
                params![email],
                |row| {
                    Ok(UserRecord {
                        id: row.get(0)?,
                        email: row.get(1)?,
                        password_hash: row.get(2)?,
                        disabled: row.get::<_, i64>(3)? != 0,
                        created_at_ms: row.get(4)?,
                        updated_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(row)
    }

    pub fn set_user_password(
        &self,
        raw_email: &str,
        new_password_hash: &str,
        revoke_sessions: bool,
    ) -> Result<usize, StoreError> {
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let user_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };

        tx.execute(
            "UPDATE users SET password_hash = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![new_password_hash, now, user_id],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        let revoked = if revoke_sessions {
            tx.execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE user_id = ?2 AND revoked_at_ms IS NULL",
                params![now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?
        } else {
            0
        };

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(revoked)
    }

    pub fn set_user_disabled(&self, raw_email: &str, disabled: bool) -> Result<usize, StoreError> {
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let user_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };

        tx.execute(
            "UPDATE users SET disabled = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![if disabled { 1i64 } else { 0i64 }, now, user_id],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        let revoked = if disabled {
            tx.execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE user_id = ?2 AND revoked_at_ms IS NULL",
                params![now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?
        } else {
            0
        };

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(revoked)
    }

    pub fn list_users(&self) -> Result<Vec<UserSummary>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT u.id, u.email, u.disabled, p.revision,
                        (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at_ms IS NULL) AS active_devices,
                        u.created_at_ms
                 FROM users u
                 LEFT JOIN profiles p ON p.user_id = u.id
                 ORDER BY u.email ASC",
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        let rows = stmt
            .query_map([], |row| {
                let rev: Option<i64> = row.get(3)?;
                Ok(UserSummary {
                    id: row.get(0)?,
                    email: row.get(1)?,
                    disabled: row.get::<_, i64>(2)? != 0,
                    profile_revision: rev.map(|r| r as u64),
                    active_devices: row.get(4)?,
                    created_at_ms: row.get(5)?,
                })
            })
            .map_err(|e| StoreError::Database(e.into()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| StoreError::Database(e.into()))?);
        }
        Ok(out)
    }

    /// Store raw meow-rs YAML verbatim for `email` and bump revision (+1, starting at 1).
    pub fn set_profile(&self, raw_email: &str, yaml: &str) -> Result<ProfileRecord, StoreError> {
        let email = normalize_email(raw_email)?;
        if yaml.trim().is_empty() {
            return Err(StoreError::InvalidInput("profile YAML cannot be empty".into()));
        }
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let user_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };

        let existing_rev: Option<i64> = tx
            .query_row(
                "SELECT revision FROM profiles WHERE user_id = ?1",
                params![user_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let new_rev = existing_rev.unwrap_or(0) + 1;
        tx.execute(
            "INSERT INTO profiles (user_id, revision, yaml, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id) DO UPDATE SET
               revision = excluded.revision,
               yaml = excluded.yaml,
               updated_at_ms = excluded.updated_at_ms",
            params![user_id, new_rev, yaml, now],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;

        Ok(ProfileRecord {
            user_id,
            email,
            revision: new_rev as u64,
            yaml: yaml.to_string(),
            updated_at_ms: now,
        })
    }

    /// Bump an existing profile's revision by 1 without modifying YAML.
    pub fn bump_profile_revision(&self, raw_email: &str) -> Result<ProfileRecord, StoreError> {
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let row: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT u.id, p.revision, p.yaml
                 FROM users u
                 LEFT JOIN profiles p ON p.user_id = u.id
                 WHERE u.email = ?1",
                params![email],
                |row| Ok((row.get(0)?, row.get::<_, Option<i64>>(1)?.unwrap_or(0), row.get::<_, Option<String>>(2)?.unwrap_or_default())),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some((user_id, rev, yaml)) = row else {
            return Err(StoreError::UserNotFound(email));
        };
        if rev < 1 {
            return Err(StoreError::ProfileNotFound(email));
        }

        let new_rev = rev + 1;
        tx.execute(
            "UPDATE profiles SET revision = ?1, updated_at_ms = ?2 WHERE user_id = ?3",
            params![new_rev, now, user_id],
        )
        .map_err(|e| StoreError::Database(e.into()))?;
        tx.commit().map_err(|e| StoreError::Database(e.into()))?;

        Ok(ProfileRecord {
            user_id,
            email,
            revision: new_rev as u64,
            yaml,
            updated_at_ms: now,
        })
    }

    pub fn get_profile_by_user_id(&self, user_id: i64) -> Result<Option<ProfileRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT p.user_id, u.email, p.revision, p.yaml, p.updated_at_ms
                 FROM profiles p
                 JOIN users u ON u.id = p.user_id
                 WHERE p.user_id = ?1",
                params![user_id],
                |row| {
                    Ok(ProfileRecord {
                        user_id: row.get(0)?,
                        email: row.get(1)?,
                        revision: row.get::<_, i64>(2)? as u64,
                        yaml: row.get(3)?,
                        updated_at_ms: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(row)
    }

    pub fn get_profile_by_email(&self, raw_email: &str) -> Result<Option<ProfileRecord>, StoreError> {
        let email = normalize_email(raw_email)?;
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT p.user_id, u.email, p.revision, p.yaml, p.updated_at_ms
                 FROM profiles p
                 JOIN users u ON u.id = p.user_id
                 WHERE u.email = ?1",
                params![email],
                |row| {
                    Ok(ProfileRecord {
                        user_id: row.get(0)?,
                        email: row.get(1)?,
                        revision: row.get::<_, i64>(2)? as u64,
                        yaml: row.get(3)?,
                        updated_at_ms: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(row)
    }

    /// Create a new device-bound session, revoking any previously active sessions
    /// for the same `(user_id, device_id)` pair.
    pub fn create_device_session(
        &self,
        user_id: i64,
        device_id: &str,
        token_hash: &str,
    ) -> Result<i64, StoreError> {
        self.create_device_session_with_info(user_id, device_id, token_hash, None)
    }

    /// Create a new device-bound session, revoking any previously active sessions
    /// for the same `(user_id, device_id)` pair, and optionally persisting sanitized
    /// device metadata within the same transaction.
    pub fn create_device_session_with_info(
        &self,
        user_id: i64,
        device_id: &str,
        token_hash: &str,
        device_info: Option<&DeviceInfo>,
    ) -> Result<i64, StoreError> {
        validate_device_id(device_id)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        tx.execute(
            "UPDATE sessions
             SET revoked_at_ms = ?1
             WHERE user_id = ?2 AND device_id = ?3 AND revoked_at_ms IS NULL",
            params![now, user_id, device_id],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        tx.execute(
            "INSERT INTO sessions (user_id, device_id, token_hash, created_at_ms, last_seen_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?4, NULL)",
            params![user_id, device_id, token_hash, now],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        let session_id = tx.last_insert_rowid();

        if let Some(info) = device_info.filter(|i| !i.is_empty()) {
            upsert_device_info_tx(&tx, user_id, device_id, info, now)?;
        }

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(session_id)
    }

    /// Persist sanitized device metadata for `(user_id, device_id)` only if `session_id`
    /// is still active (not revoked) and belongs to a non-disabled user.
    /// Skips writing when all incoming fields are already covered by stored metadata.
    pub fn upsert_device_info_for_session(
        &self,
        session_id: i64,
        user_id: i64,
        device_id: &str,
        incoming: &DeviceInfo,
    ) -> Result<DeviceInfoWriteOutcome, StoreError> {
        if incoming.is_empty() {
            return Ok(DeviceInfoWriteOutcome::Unchanged(DeviceInfo::default()));
        }
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let active: Option<i64> = tx
            .query_row(
                "SELECT 1
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.id = ?1
                   AND s.user_id = ?2
                   AND s.device_id = ?3
                   AND s.revoked_at_ms IS NULL
                   AND u.disabled = 0",
                params![session_id, user_id, device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        if active.is_none() {
            return Ok(DeviceInfoWriteOutcome::SessionInactive);
        }

        let outcome = upsert_device_info_tx(&tx, user_id, device_id, incoming, now)?;
        if matches!(outcome, DeviceInfoWriteOutcome::Updated(_)) {
            tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        }
        Ok(outcome)
    }

    /// Look up an active, non-revoked session for a non-disabled user and note it was seen.
    pub fn authenticate_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        let now = now_ms();
        let conn = self.lock_conn()?;
        let session = conn
            .query_row(
                "SELECT s.id, s.user_id, u.email, s.device_id, s.last_seen_at_ms
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1
                   AND s.revoked_at_ms IS NULL
                   AND u.disabled = 0",
                params![token_hash],
                |row| {
                    Ok((
                        AuthenticatedSession {
                            session_id: row.get(0)?,
                            user_id: row.get(1)?,
                            email: row.get(2)?,
                            device_id: row.get(3)?,
                        },
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        Ok(session.map(|(session, last_seen)| {
            touch_session(&conn, session.session_id, last_seen, now);
            session
        }))
    }

    /// Recheck an open connection: its user's profile revision (0 without a profile), or `None`
    /// once the session is revoked or the user disabled.
    pub fn poll_session(
        &self,
        session_id: i64,
        token_hash: &str,
    ) -> Result<Option<u64>, StoreError> {
        let now = now_ms();
        let conn = self.lock_conn()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT COALESCE(p.revision, 0), s.last_seen_at_ms
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 LEFT JOIN profiles p ON p.user_id = s.user_id
                 WHERE s.id = ?1
                   AND s.token_hash = ?2
                   AND s.revoked_at_ms IS NULL
                   AND u.disabled = 0",
                params![session_id, token_hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        Ok(row.map(|(revision, last_seen)| {
            touch_session(&conn, session_id, last_seen, now);
            revision as u64
        }))
    }

    pub fn revoke_session_by_id(&self, session_id: i64) -> Result<usize, StoreError> {
        let now = now_ms();
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
                params![now, session_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(changed)
    }

    pub fn revoke_device(
        &self,
        device_id: &str,
        raw_email: Option<&str>,
    ) -> Result<usize, StoreError> {
        validate_device_id(device_id)?;
        let now = now_ms();
        let conn = self.lock_conn()?;
        let changed = if let Some(raw_email) = raw_email {
            let email = normalize_email(raw_email)?;
            conn.execute(
                "UPDATE sessions
                 SET revoked_at_ms = ?1
                 WHERE device_id = ?2
                   AND revoked_at_ms IS NULL
                   AND user_id = (SELECT id FROM users WHERE email = ?3)",
                params![now, device_id, email],
            )
            .map_err(|e| StoreError::Database(e.into()))?
        } else {
            conn.execute(
                "UPDATE sessions
                 SET revoked_at_ms = ?1
                 WHERE device_id = ?2 AND revoked_at_ms IS NULL",
                params![now, device_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?
        };
        Ok(changed)
    }

    pub fn revoke_all_devices_for_email(&self, raw_email: &str) -> Result<usize, StoreError> {
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let conn = self.lock_conn()?;
        let user_id: Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;
        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };
        let changed = conn
            .execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE user_id = ?2 AND revoked_at_ms IS NULL",
                params![now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(changed)
    }

    pub fn list_devices(
        &self,
        raw_email: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<DeviceSessionInfo>, StoreError> {
        let email = match raw_email {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        let conn = self.lock_conn()?;

        let sql = match (email.is_some(), include_revoked) {
            (true, true) => {
                "SELECT s.id, u.email, s.device_id, s.created_at_ms, s.last_seen_at_ms, s.revoked_at_ms
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE u.email = ?1
                 ORDER BY s.created_at_ms DESC"
            }
            (true, false) => {
                "SELECT s.id, u.email, s.device_id, s.created_at_ms, s.last_seen_at_ms, s.revoked_at_ms
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE u.email = ?1 AND s.revoked_at_ms IS NULL
                 ORDER BY s.created_at_ms DESC"
            }
            (false, true) => {
                "SELECT s.id, u.email, s.device_id, s.created_at_ms, s.last_seen_at_ms, s.revoked_at_ms
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 ORDER BY s.created_at_ms DESC"
            }
            (false, false) => {
                "SELECT s.id, u.email, s.device_id, s.created_at_ms, s.last_seen_at_ms, s.revoked_at_ms
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.revoked_at_ms IS NULL
                 ORDER BY s.created_at_ms DESC"
            }
        };

        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| StoreError::Database(e.into()))?;

        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(DeviceSessionInfo {
                session_id: row.get(0)?,
                email: row.get(1)?,
                device_id: row.get(2)?,
                created_at_ms: row.get(3)?,
                last_seen_at_ms: row.get(4)?,
                revoked_at_ms: row.get(5)?,
            })
        };

        let mut out = Vec::new();
        if let Some(email) = email {
            let rows = stmt
                .query_map(params![email], map_row)
                .map_err(|e| StoreError::Database(e.into()))?;
            for r in rows {
                out.push(r.map_err(|e| StoreError::Database(e.into()))?);
            }
        } else {
            let rows = stmt
                .query_map([], map_row)
                .map_err(|e| StoreError::Database(e.into()))?;
            for r in rows {
                out.push(r.map_err(|e| StoreError::Database(e.into()))?);
            }
        }
        Ok(out)
    }

    /// Idempotently insert an interval aggregate report.
    /// Re-submitting the same `report_id` from the same `(user_id, device_id)` returns `Duplicate`.
    /// Submitting an existing `report_id` belonging to another `(user_id, device_id)` returns `ReportConflict`.
    pub fn record_report(&self, input: &ReportInput) -> Result<ReportInsertOutcome, StoreError> {
        self.record_report_at(input, now_ms())
    }

    pub fn summarize_reports(
        &self,
        raw_email: Option<&str>,
        device_id: Option<&str>,
    ) -> Result<Vec<ReportAggregateRow>, StoreError> {
        let email = match raw_email {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        let conn = self.lock_conn()?;
        let user_id = match email.as_deref() {
            Some(e) => match resolve_user_id(&conn, e)? {
                Some(id) => Some(id),
                None => return Ok(Vec::new()),
            },
            None => None,
        };

        let mut stmt = conn
            .prepare(
                "SELECT u.email, combined.device_id,
                        COALESCE(SUM(combined.report_count), 0) AS report_count,
                        COALESCE(SUM(combined.uploaded_bytes), 0) AS total_uploaded,
                        COALESCE(SUM(combined.downloaded_bytes), 0) AS total_downloaded,
                        MIN(combined.first_started_at_ms) AS first_started,
                        MAX(combined.last_ended_at_ms) AS last_ended
                 FROM (
                     SELECT user_id, device_id,
                            COUNT(*) AS report_count,
                            COALESCE(SUM(uploaded_bytes), 0) AS uploaded_bytes,
                            COALESCE(SUM(downloaded_bytes), 0) AS downloaded_bytes,
                            MIN(started_at_ms) AS first_started_at_ms,
                            MAX(ended_at_ms) AS last_ended_at_ms
                     FROM reports
                     WHERE (?1 IS NULL OR user_id = ?1)
                       AND (?2 IS NULL OR device_id = ?2)
                     GROUP BY user_id, device_id
                     UNION ALL
                     SELECT user_id, device_id,
                            COALESCE(SUM(report_count), 0) AS report_count,
                            COALESCE(SUM(uploaded_bytes), 0) AS uploaded_bytes,
                            COALESCE(SUM(downloaded_bytes), 0) AS downloaded_bytes,
                            MIN(first_started_at_ms) AS first_started_at_ms,
                            MAX(last_ended_at_ms) AS last_ended_at_ms
                     FROM report_rollups
                     WHERE (?1 IS NULL OR user_id = ?1)
                       AND (?2 IS NULL OR device_id = ?2)
                     GROUP BY user_id, device_id
                 ) AS combined
                 JOIN users u ON u.id = combined.user_id
                 GROUP BY u.email, combined.device_id
                 ORDER BY u.email ASC, combined.device_id ASC",
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        let rows = stmt
            .query_map(params![user_id, device_id], |row| {
                Ok(ReportAggregateRow {
                    email: row.get(0)?,
                    device_id: row.get(1)?,
                    report_count: row.get(2)?,
                    total_uploaded_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                    total_downloaded_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    first_started_at_ms: row.get(5)?,
                    last_ended_at_ms: row.get(6)?,
                })
            })
            .map_err(|e| StoreError::Database(e.into()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Database(e.into()))?);
        }
        Ok(out)
    }

    pub fn list_reports(
        &self,
        raw_email: Option<&str>,
        device_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReportRecord>, StoreError> {
        let email = match raw_email {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        let limit_i64 = i64::try_from(limit.max(1)).unwrap_or(100);
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT r.report_id, u.email, r.device_id, r.revision,
                        r.started_at_ms, r.ended_at_ms,
                        r.uploaded_bytes, r.downloaded_bytes, r.received_at_ms
                 FROM reports r
                 JOIN users u ON u.id = r.user_id
                 WHERE (?1 IS NULL OR u.email = ?1)
                   AND (?2 IS NULL OR r.device_id = ?2)
                 ORDER BY r.received_at_ms DESC, r.rowid DESC
                 LIMIT ?3",
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        let rows = stmt
            .query_map(params![email, device_id, limit_i64], |row| {
                Ok(ReportRecord {
                    report_id: row.get(0)?,
                    email: row.get(1)?,
                    device_id: row.get(2)?,
                    revision: row.get::<_, i64>(3)?.max(0) as u64,
                    started_at_ms: row.get(4)?,
                    ended_at_ms: row.get(5)?,
                    uploaded_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                    downloaded_bytes: row.get::<_, i64>(7)?.max(0) as u64,
                    received_at_ms: row.get(8)?,
                })
            })
            .map_err(|e| StoreError::Database(e.into()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Database(e.into()))?);
        }
        Ok(out)
    }

    /// Idempotently store a batch of opt-in TCP connection diagnostics for `(user_id, device_id)`.
    /// Prunes diagnostic rows older than 7 days on write.
    pub fn record_diagnostics(
        &self,
        user_id: i64,
        device_id: &str,
        items: &[DiagnosticConnectionInput],
    ) -> Result<DiagnosticsInsertOutcome, StoreError> {
        self.record_diagnostics_at(user_id, device_id, items, now_ms())
    }

    pub fn record_diagnostics_at(
        &self,
        user_id: i64,
        device_id: &str,
        items: &[DiagnosticConnectionInput],
        now: i64,
    ) -> Result<DiagnosticsInsertOutcome, StoreError> {
        self.insert_diagnostics(user_id, device_id, None, items, now)
    }

    /// As [`Self::record_diagnostics`] for an authenticated upload: newly stored failed or
    /// timed-out samples also become fault logs that point back to them by connection id.
    pub fn record_session_diagnostics(
        &self,
        user_id: i64,
        device_id: &str,
        origin: DiagnosticsOrigin,
        items: &[DiagnosticConnectionInput],
    ) -> Result<DiagnosticsInsertOutcome, StoreError> {
        self.insert_diagnostics(user_id, device_id, Some(origin), items, now_ms())
    }

    fn insert_diagnostics(
        &self,
        user_id: i64,
        device_id: &str,
        origin: Option<DiagnosticsOrigin>,
        items: &[DiagnosticConnectionInput],
        now: i64,
    ) -> Result<DiagnosticsInsertOutcome, StoreError> {
        validate_device_id(device_id)?;
        if items.len() > MAX_DIAGNOSTIC_BATCH {
            return Err(StoreError::InvalidInput(format!(
                "diagnostics batch exceeds maximum of {MAX_DIAGNOSTIC_BATCH} connections"
            )));
        }

        struct ValidatedDiagnostic {
            sample_id: String,
            started_at_ms: i64,
            ended_at_ms: i64,
            domain: String,
            uploaded_i64: i64,
            downloaded_i64: i64,
            route_json: String,
            rule: Option<String>,
            policy: Option<String>,
            outbound: Option<String>,
            network: Option<String>,
            status: Option<String>,
            latency_i64: Option<i64>,
            detail: Option<FlowDetail>,
            detail_json: Option<String>,
        }

        let mut validated = Vec::with_capacity(items.len());
        for item in items {
            let parsed_uuid = Uuid::parse_str(item.sample_id.trim()).map_err(|_| {
                StoreError::InvalidInput("diagnostic connection id must be a valid UUID".into())
            })?;
            if item.started_at_ms < 0 || item.ended_at_ms < item.started_at_ms {
                return Err(StoreError::InvalidInput(
                    "invalid connection timestamps: require 0 <= startedAt <= endedAt".into(),
                ));
            }
            let uploaded_i64 = i64::try_from(item.uploaded_bytes)
                .map_err(|_| StoreError::InvalidInput("uploaded exceeds i64 range".into()))?;
            let downloaded_i64 = i64::try_from(item.downloaded_bytes)
                .map_err(|_| StoreError::InvalidInput("downloaded exceeds i64 range".into()))?;
            let domain = sanitize_diagnostic_domain(&item.domain)?;
            let route = sanitize_diagnostic_route(&item.route)?;
            let route_json = serde_json::to_string(&route)
                .map_err(|e| StoreError::Database(anyhow!("failed to encode route JSON: {e}")))?;
            let rule = match item.rule.as_deref() {
                Some(v) => Some(sanitize_diagnostic_label("rule", v)?),
                None => None,
            };
            let policy = match item.policy.as_deref() {
                Some(v) => Some(sanitize_diagnostic_label("policy", v)?),
                None => None,
            };
            let outbound = match item.outbound.as_deref() {
                Some(v) => Some(sanitize_diagnostic_label("outbound", v)?),
                None => None,
            };
            let network = match item.network.as_deref() {
                Some(v) => Some(sanitize_diagnostic_network(v)?),
                None => None,
            };
            // HTTP /v1/diagnostics only accepts ended connection samples.
            let status = match item.status.as_deref() {
                Some(v) => Some(sanitize_diagnostic_status(v, false)?),
                None => None,
            };
            let latency_i64 = match item.latency_ms {
                Some(ms) => Some(
                    i64::try_from(ms)
                        .map_err(|_| StoreError::InvalidInput("latencyMs exceeds i64 range".into()))?,
                ),
                None => None,
            };

            let detail = FlowDetail::sanitize(&item.detail, status.as_deref());
            let detail_json = detail
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| StoreError::Database(anyhow!("failed to encode detail JSON: {e}")))?;

            validated.push(ValidatedDiagnostic {
                sample_id: parsed_uuid.hyphenated().to_string(),
                started_at_ms: item.started_at_ms,
                ended_at_ms: item.ended_at_ms,
                domain,
                uploaded_i64,
                downloaded_i64,
                route_json,
                rule,
                policy,
                outbound,
                network,
                status,
                latency_i64,
                detail,
                detail_json,
            });
        }

        let cutoff = now.saturating_sub(DIAGNOSTICS_RETENTION_MS);
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        tx.execute(
            "DELETE FROM diagnostic_connections WHERE received_at_ms < ?1",
            params![cutoff],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        // Only newly stored samples are logged, so a retried upload cannot inflate counts.
        let mut failures = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR IGNORE INTO diagnostic_connections (
                        user_id, device_id, sample_id,
                        started_at_ms, ended_at_ms, domain,
                        uploaded_bytes, downloaded_bytes, route_json, received_at_ms,
                        rule, policy, outbound, network, status, latency_ms, detail_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                )
                .map_err(|e| StoreError::Database(e.into()))?;

            for entry in &validated {
                let changed = stmt
                    .execute(params![
                        user_id,
                        device_id,
                        entry.sample_id,
                        entry.started_at_ms,
                        entry.ended_at_ms,
                        entry.domain,
                        entry.uploaded_i64,
                        entry.downloaded_i64,
                        entry.route_json,
                        now,
                        entry.rule,
                        entry.policy,
                        entry.outbound,
                        entry.network,
                        entry.status,
                        entry.latency_i64,
                        entry.detail_json
                    ])
                    .map_err(|e| StoreError::Database(e.into()))?;
                if changed == 1 {
                    accepted += 1;
                    if matches!(entry.status.as_deref(), Some("failed" | "timeout")) {
                        let detail = entry.detail.as_ref();
                        failures.push(FlowFailure {
                            connection_id: &entry.sample_id,
                            ended_at_ms: entry.ended_at_ms,
                            timed_out: entry.status.as_deref() == Some("timeout"),
                            stage: detail.and_then(|d| d.stage.as_deref()),
                            reason: detail.and_then(|d| d.reason.as_deref()),
                        });
                    }
                } else {
                    duplicates += 1;
                }
            }
        }
        if let Some(origin) = origin {
            runtime_logs::record_flow_failures(&tx, user_id, device_id, origin, &failures, now)?;
        }

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(DiagnosticsInsertOutcome {
            accepted,
            duplicates,
        })
    }

    /// Delete expired diagnostic rows (older than 7 days) and run one bounded incremental
    /// report compaction pass (raw 24h -> minute 7d -> hour 90d -> daily long term, plus
    /// pruning expired report deduplication tombstones).
    ///
    /// Returns the number of deleted diagnostic connection rows.
    pub fn prune_expired_diagnostics(&self, now: i64) -> Result<usize, StoreError> {
        let cutoff = now.saturating_sub(DIAGNOSTICS_RETENTION_MS);
        let deleted = self.prune_diagnostics(cutoff)?;
        let _ = self.compact_reports_at(now)?;
        Ok(deleted)
    }

    pub fn list_diagnostic_connections(
        &self,
        raw_email: Option<&str>,
        device_id: Option<&str>,
        raw_domain: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DiagnosticConnectionRecord>, StoreError> {
        self.list_diagnostic_connections_at(raw_email, device_id, raw_domain, limit, now_ms())
    }

    pub fn list_diagnostic_connections_at(
        &self,
        raw_email: Option<&str>,
        device_id: Option<&str>,
        raw_domain: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<DiagnosticConnectionRecord>, StoreError> {
        let email = match raw_email {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        let domain = match raw_domain {
            Some(d) => Some(sanitize_diagnostic_domain(d)?),
            None => None,
        };
        let limit_i64 = i64::try_from(limit.max(1)).unwrap_or(100);
        let cutoff = now.saturating_sub(DIAGNOSTICS_RETENTION_MS);
        let conn = self.lock_conn()?;

        conn.execute(
            "DELETE FROM diagnostic_connections WHERE received_at_ms < ?1",
            params![cutoff],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        let mut stmt = conn
            .prepare(
                "SELECT d.sample_id, u.email, d.device_id,
                        d.started_at_ms, d.ended_at_ms, d.domain,
                        d.uploaded_bytes, d.downloaded_bytes, d.route_json, d.received_at_ms
                 FROM diagnostic_connections d
                 JOIN users u ON u.id = d.user_id
                 WHERE (?1 IS NULL OR u.email = ?1)
                   AND (?2 IS NULL OR d.device_id = ?2)
                   AND (?3 IS NULL OR d.domain = ?3)
                 ORDER BY d.ended_at_ms DESC, d.received_at_ms DESC, d.sample_id DESC
                 LIMIT ?4",
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        let rows = stmt
            .query_map(params![email, device_id, domain, limit_i64], |row| {
                let route_json: String = row.get(8)?;
                let route: Vec<String> = serde_json::from_str(&route_json).unwrap_or_default();
                Ok(DiagnosticConnectionRecord {
                    sample_id: row.get(0)?,
                    email: row.get(1)?,
                    device_id: row.get(2)?,
                    started_at_ms: row.get(3)?,
                    ended_at_ms: row.get(4)?,
                    domain: row.get(5)?,
                    uploaded_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                    downloaded_bytes: row.get::<_, i64>(7)?.max(0) as u64,
                    route,
                    received_at_ms: row.get(9)?,
                })
            })
            .map_err(|e| StoreError::Database(e.into()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Database(e.into()))?);
        }
        Ok(out)
    }

    /// Atomically update a user's `disabled` flag and/or password hash.
    /// Disabling a user or resetting their password revokes all active device sessions.
    pub fn update_user_admin(
        &self,
        raw_email: &str,
        disabled: Option<bool>,
        new_password_hash: Option<&str>,
    ) -> Result<(), StoreError> {
        if disabled.is_none() && new_password_hash.is_none() {
            return Err(StoreError::InvalidInput(
                "must specify at least one of 'disabled' or 'password'".into(),
            ));
        }
        let email = normalize_email(raw_email)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let user_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };

        let mut revoke_sessions = false;
        if let Some(is_disabled) = disabled {
            tx.execute(
                "UPDATE users SET disabled = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![if is_disabled { 1i64 } else { 0i64 }, now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
            if is_disabled {
                revoke_sessions = true;
            }
        }

        if let Some(pw_hash) = new_password_hash {
            tx.execute(
                "UPDATE users SET password_hash = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![pw_hash, now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
            revoke_sessions = true;
        }

        if revoke_sessions {
            tx.execute(
                "UPDATE sessions SET revoked_at_ms = ?1 WHERE user_id = ?2 AND revoked_at_ms IS NULL",
                params![now, user_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
        }

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(())
    }

    /// List deduplicated `(email, device_id)` device records for the admin UI,
    /// including both active and revoked devices.
    pub fn list_admin_devices(
        &self,
        raw_email: Option<&str>,
    ) -> Result<Vec<AdminDeviceRow>, StoreError> {
        let email = match raw_email {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT u.email,
                        s.device_id,
                        MIN(s.created_at_ms) AS created_at_ms,
                        MAX(s.last_seen_at_ms) AS last_seen_at_ms,
                        CASE WHEN SUM(CASE WHEN s.revoked_at_ms IS NULL THEN 1 ELSE 0 END) > 0
                             THEN 0 ELSE 1 END AS revoked,
                        di.info_json
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 LEFT JOIN device_info di ON di.user_id = s.user_id AND di.device_id = s.device_id
                 WHERE (?1 IS NULL OR u.email = ?1)
                 GROUP BY s.user_id, u.email, s.device_id, di.info_json
                 ORDER BY revoked ASC, last_seen_at_ms DESC, u.email ASC, s.device_id ASC",
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        let rows = stmt
            .query_map(params![email], |row| {
                let info_json: Option<String> = row.get(5)?;
                Ok(AdminDeviceRow {
                    email: row.get(0)?,
                    device_id: row.get(1)?,
                    created_at_ms: row.get(2)?,
                    last_seen_at_ms: row.get(3)?,
                    revoked: row.get::<_, i64>(4)? != 0,
                    device_info: info_json.as_deref().and_then(deserialize_device_info),
                })
            })
            .map_err(|e| StoreError::Database(e.into()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Database(e.into()))?);
        }
        Ok(out)
    }

    /// Revoke all active sessions for `(email, device_id)`, returning `UserNotFound`
    /// if the account does not exist. Idempotent if the device is already revoked.
    pub fn revoke_user_device_checked(
        &self,
        raw_email: &str,
        device_id: &str,
    ) -> Result<usize, StoreError> {
        let email = normalize_email(raw_email)?;
        validate_device_id(device_id)?;
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let user_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some(user_id) = user_id else {
            return Err(StoreError::UserNotFound(email));
        };

        let changed = tx
            .execute(
                "UPDATE sessions
                 SET revoked_at_ms = ?1
                 WHERE user_id = ?2 AND device_id = ?3 AND revoked_at_ms IS NULL",
                params![now, user_id, device_id],
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(changed)
    }

    /// Record an aggregate report using an explicit `now` receipt timestamp (useful for testing).
    pub fn record_report_at(
        &self,
        input: &ReportInput,
        now: i64,
    ) -> Result<ReportInsertOutcome, StoreError> {
        let rev_i64 = i64::try_from(input.revision)
            .map_err(|_| StoreError::InvalidInput("revision exceeds i64 range".into()))?;
        let up_i64 = i64::try_from(input.uploaded_bytes)
            .map_err(|_| StoreError::InvalidInput("uploaded exceeds i64 range".into()))?;
        let down_i64 = i64::try_from(input.downloaded_bytes)
            .map_err(|_| StoreError::InvalidInput("downloaded exceeds i64 range".into()))?;
        if input.started_at_ms < 0 || input.ended_at_ms < input.started_at_ms {
            return Err(StoreError::InvalidInput(
                "invalid interval timestamps: require 0 <= startedAt <= endedAt".into(),
            ));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT user_id, device_id FROM reports WHERE report_id = ?1",
                params![input.report_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        if let Some((owner_user_id, owner_device_id)) = existing {
            if owner_user_id == input.user_id && owner_device_id == input.device_id {
                return Ok(ReportInsertOutcome::Duplicate);
            }
            return Err(StoreError::ReportConflict);
        }

        let compacted_existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT user_id, device_id FROM report_dedup WHERE report_id = ?1",
                params![input.report_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        if let Some((owner_user_id, owner_device_id)) = compacted_existing {
            if owner_user_id == input.user_id && owner_device_id == input.device_id {
                return Ok(ReportInsertOutcome::Duplicate);
            }
            return Err(StoreError::ReportConflict);
        }

        tx.execute(
            "INSERT INTO reports (
                report_id, user_id, device_id, revision,
                started_at_ms, ended_at_ms, uploaded_bytes, downloaded_bytes, received_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                input.report_id,
                input.user_id,
                input.device_id,
                rev_i64,
                input.started_at_ms,
                input.ended_at_ms,
                up_i64,
                down_i64,
                now
            ],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(ReportInsertOutcome::Inserted)
    }

    /// Compute admin dashboard statistics over `[from_ms, to_ms)` bucketed by `bucket_ms`.
    /// Totals, series, topUsers, and activeDevices (last 60s) come from `reports`;
    /// topRoutes and topDomains (top 10) come from `diagnostic_connections`.
    pub fn admin_stats(&self, query: &StatsQuery, now: i64) -> Result<AdminStats, StoreError> {
        if query.bucket_ms <= 0 {
            return Err(StoreError::InvalidInput(
                "bucket must be a positive integer in milliseconds".into(),
            ));
        }
        if let Some(f) = query.from_ms {
            if f < 0 {
                return Err(StoreError::InvalidInput("from must be >= 0".into()));
            }
        }
        if let Some(t) = query.to_ms {
            if t < 0 {
                return Err(StoreError::InvalidInput("to must be >= 0".into()));
            }
        }
        if let (Some(f), Some(t)) = (query.from_ms, query.to_ms) {
            if f > t {
                return Err(StoreError::InvalidInput("require from <= to".into()));
            }
        }

        let email = match query.email.as_deref() {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        if let Some(ref did) = query.device_id {
            validate_device_id(did)?;
        }
        let device_id = query.device_id.as_deref();

        let diag_cutoff = now.saturating_sub(DIAGNOSTICS_RETENTION_MS);
        let active_from = now.saturating_sub(60_000);
        let active_to = now.saturating_add(60_000);

        self.prune_diagnostics(diag_cutoff)?;
        let mut conn = self.lock_reader()?;

        let user_id = match email.as_deref() {
            Some(e) => match resolve_user_id(&conn, e)? {
                Some(id) => Some(id),
                None => {
                    return Ok(AdminStats {
                        uploaded_bytes: 0,
                        downloaded_bytes: 0,
                        reports: 0,
                        active_devices: 0,
                        series: Vec::new(),
                        top_users: Vec::new(),
                        top_routes: Vec::new(),
                        top_domains: Vec::new(),
                    });
                }
            },
            None => None,
        };

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| StoreError::Database(e.into()))?;

        // 1. Totals from raw reports + compacted rollups in [from, to)
        let (uploaded_bytes, downloaded_bytes, reports): (u64, u64, i64) = tx
            .query_row(
                "SELECT COALESCE(SUM(up), 0),
                        COALESCE(SUM(down), 0),
                        COALESCE(SUM(cnt), 0)
                 FROM (
                     SELECT SUM(uploaded_bytes) AS up,
                            SUM(downloaded_bytes) AS down,
                            COUNT(*) AS cnt
                     FROM reports
                     WHERE (?1 IS NULL OR ended_at_ms >= ?1)
                       AND (?2 IS NULL OR ended_at_ms < ?2)
                       AND (?3 IS NULL OR user_id = ?3)
                       AND (?4 IS NULL OR device_id = ?4)
                     UNION ALL
                     SELECT SUM(uploaded_bytes) AS up,
                            SUM(downloaded_bytes) AS down,
                            SUM(report_count) AS cnt
                     FROM report_rollups
                     WHERE tier IN (1, 2, 3)
                       AND (?1 IS NULL OR bucket_start_ms >= ?1)
                       AND (?2 IS NULL OR bucket_start_ms < ?2)
                       AND (?3 IS NULL OR user_id = ?3)
                       AND (?4 IS NULL OR device_id = ?4)
                 )",
                params![query.from_ms, query.to_ms, user_id, device_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?.max(0) as u64,
                        row.get::<_, i64>(1)?.max(0) as u64,
                        row.get(2)?,
                    ))
                },
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        // 2. Active devices: distinct (user_id, device_id) reporting within last 60s
        let active_devices: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM (
                     SELECT 1
                     FROM reports
                     WHERE received_at_ms >= ?1
                       AND ended_at_ms >= ?1
                       AND ended_at_ms <= ?2
                       AND (?3 IS NULL OR user_id = ?3)
                       AND (?4 IS NULL OR device_id = ?4)
                     GROUP BY user_id, device_id
                 )",
                params![active_from, active_to, user_id, device_id],
                |row| row.get(0),
            )
            .map_err(|e| StoreError::Database(e.into()))?;

        // 3. Time-series buckets from raw reports + rollups: at = floor(ts / bucket) * bucket
        let mut series = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT bucket_at,
                            COALESCE(SUM(up), 0) AS up_bytes,
                            COALESCE(SUM(down), 0) AS down_bytes
                     FROM (
                         SELECT (ended_at_ms / ?5) * ?5 AS bucket_at,
                                uploaded_bytes AS up,
                                downloaded_bytes AS down
                         FROM reports
                         WHERE (?1 IS NULL OR ended_at_ms >= ?1)
                           AND (?2 IS NULL OR ended_at_ms < ?2)
                           AND (?3 IS NULL OR user_id = ?3)
                           AND (?4 IS NULL OR device_id = ?4)
                         UNION ALL
                         SELECT (bucket_start_ms / ?5) * ?5 AS bucket_at,
                                uploaded_bytes AS up,
                                downloaded_bytes AS down
                         FROM report_rollups
                         WHERE tier IN (1, 2, 3)
                           AND (?1 IS NULL OR bucket_start_ms >= ?1)
                           AND (?2 IS NULL OR bucket_start_ms < ?2)
                           AND (?3 IS NULL OR user_id = ?3)
                           AND (?4 IS NULL OR device_id = ?4)
                     )
                     GROUP BY bucket_at
                     ORDER BY bucket_at ASC",
                )
                .map_err(|e| StoreError::Database(e.into()))?;
            let rows = stmt
                .query_map(
                    params![query.from_ms, query.to_ms, user_id, device_id, query.bucket_ms],
                    |row| {
                        Ok(StatsSeriesPoint {
                            at_ms: row.get(0)?,
                            uploaded_bytes: row.get::<_, i64>(1)?.max(0) as u64,
                            downloaded_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                        })
                    },
                )
                .map_err(|e| StoreError::Database(e.into()))?;
            for r in rows {
                series.push(r.map_err(|e| StoreError::Database(e.into()))?);
            }
        }

        // 4. Top 10 users from raw reports + rollups
        let mut top_users = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT u.email,
                            COALESCE(SUM(c.up), 0) AS up_bytes,
                            COALESCE(SUM(c.down), 0) AS down_bytes
                     FROM (
                         SELECT user_id,
                                SUM(uploaded_bytes) AS up,
                                SUM(downloaded_bytes) AS down
                         FROM reports
                         WHERE (?1 IS NULL OR ended_at_ms >= ?1)
                           AND (?2 IS NULL OR ended_at_ms < ?2)
                           AND (?3 IS NULL OR user_id = ?3)
                           AND (?4 IS NULL OR device_id = ?4)
                         GROUP BY user_id
                         UNION ALL
                         SELECT user_id,
                                SUM(uploaded_bytes) AS up,
                                SUM(downloaded_bytes) AS down
                         FROM report_rollups
                         WHERE tier IN (1, 2, 3)
                           AND (?1 IS NULL OR bucket_start_ms >= ?1)
                           AND (?2 IS NULL OR bucket_start_ms < ?2)
                           AND (?3 IS NULL OR user_id = ?3)
                           AND (?4 IS NULL OR device_id = ?4)
                         GROUP BY user_id
                     ) AS c
                     JOIN users u ON u.id = c.user_id
                     GROUP BY u.email
                     ORDER BY (up_bytes + down_bytes) DESC, u.email ASC
                     LIMIT 10",
                )
                .map_err(|e| StoreError::Database(e.into()))?;
            let rows = stmt
                .query_map(params![query.from_ms, query.to_ms, user_id, device_id], |row| {
                    Ok(StatsTopUser {
                        email: row.get(0)?,
                        uploaded_bytes: row.get::<_, i64>(1)?.max(0) as u64,
                        downloaded_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                    })
                })
                .map_err(|e| StoreError::Database(e.into()))?;
            for r in rows {
                top_users.push(r.map_err(|e| StoreError::Database(e.into()))?);
            }
        }

        // 5/6. Top 10 domains and routes, from one pass over diagnostic_connections. SQLite only
        // reads and filters: grouping there would sort every row once per ranking.
        let mut domain_agg: HashMap<String, TrafficSum> = HashMap::new();
        // Keyed by `route_json`, a NUL, then the `detail` fields that decide the route.
        let mut hop_agg: HashMap<String, TrafficSum> = HashMap::new();
        {
            let (filter, values) = diagnostic_stats_filter(
                &query.from_ms,
                &query.to_ms,
                &user_id,
                &device_id,
            );
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT d.domain,
                            d.route_json,
                            json_extract(d.detail_json,
                                '$.routeState', '$.stage', '$.group', '$.node'),
                            d.uploaded_bytes,
                            d.downloaded_bytes
                     FROM diagnostic_connections d{filter}"
                ))
                .map_err(|e| StoreError::Database(e.into()))?;
            let mut rows = stmt
                .query(rusqlite::params_from_iter(values))
                .map_err(|e| StoreError::Database(e.into()))?;
            let mut key = String::new();
            while let Some(row) = rows.next().map_err(|e| StoreError::Database(e.into()))? {
                let text = |column: usize| {
                    row.get_ref(column)
                        .and_then(|value| Ok(value.as_str_or_null()?))
                        .map_err(|e| StoreError::Database(e.into()))
                };
                let bytes = |column: usize| {
                    row.get::<_, i64>(column)
                        .map(|n| n.max(0) as u64)
                        .map_err(|e| StoreError::Database(e.into()))
                };
                let row_sum = TrafficSum {
                    uploaded: bytes(3)?,
                    downloaded: bytes(4)?,
                    count: 1,
                };
                add_traffic(&mut domain_agg, text(0)?.unwrap_or_default(), row_sum);
                key.clear();
                key.push_str(text(1)?.unwrap_or_default());
                key.push('\0');
                key.push_str(text(2)?.unwrap_or_default());
                add_traffic(&mut hop_agg, &key, row_sum);
            }
        }

        // Different stored rows can amount to one route, named as the `routeKey` filter names it.
        let mut route_agg: HashMap<(String, bool), TrafficSum> = HashMap::new();
        for (key, sum) in hop_agg {
            let (route_json, fields) = key.split_once('\0').unwrap_or((key.as_str(), ""));
            let parsed: Vec<String> = serde_json::from_str(route_json).unwrap_or_default();
            let effective = effective_route(parsed, None, parse_route_fields(fields).as_ref());
            route_agg
                .entry((format_route_label(&effective.path), effective.unconfirmed))
                .or_default()
                .add(sum);
        }
        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        let top_domains = top_ten(domain_agg)
            .into_iter()
            .map(|(domain, sum)| StatsTopDomain {
                domain,
                uploaded_bytes: sum.uploaded,
                downloaded_bytes: sum.downloaded,
                count: sum.count,
            })
            .collect();
        let top_routes = top_ten(route_agg)
            .into_iter()
            .map(|((route, unconfirmed), sum)| StatsTopRoute {
                route,
                unconfirmed,
                uploaded_bytes: sum.uploaded,
                downloaded_bytes: sum.downloaded,
                count: sum.count,
            })
            .collect();

        Ok(AdminStats {
            uploaded_bytes,
            downloaded_bytes,
            reports,
            active_devices,
            series,
            top_users,
            top_routes,
            top_domains,
        })
    }

    /// Which of `keys`, each `(email, device_id, connection_id)`, already have a stored sample,
    /// by position. One statement, probing the primary key once per key.
    pub fn recorded_connections(
        &self,
        keys: &[(&str, &str, String)],
    ) -> Result<HashSet<usize>, StoreError> {
        if keys.is_empty() {
            return Ok(HashSet::new());
        }
        let keys = serde_json::to_string(keys)
            .map_err(|e| StoreError::Database(anyhow!("failed to encode keys: {e}")))?;
        let conn = self.lock_conn()?;
        // CROSS JOIN fixes the loop order: the keys drive index lookups, never a history scan.
        let mut stmt = conn
            .prepare_cached(
                "SELECT k.key
                 FROM json_each(?1) k
                 CROSS JOIN users u ON u.email = json_extract(k.value, '$[0]')
                 CROSS JOIN diagnostic_connections d
                   ON d.user_id = u.id
                  AND d.device_id = json_extract(k.value, '$[1]')
                  AND d.sample_id = json_extract(k.value, '$[2]')",
            )
            .map_err(|e| StoreError::Database(e.into()))?;
        let positions = stmt
            .query_map(params![keys], |row| row.get::<_, i64>(0))
            .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(positions.into_iter().map(|p| p as usize).collect())
    }

    /// Paginated diagnostic connections query with optional `[from_ms, to_ms)`, `email`,
    /// `deviceId`, and partial case-insensitive `domain` and `route` search; newest first.
    pub fn list_admin_connections(
        &self,
        query: &ConnectionsQuery,
        now: i64,
    ) -> Result<AdminConnectionsPage, StoreError> {
        if let Some(f) = query.from_ms {
            if f < 0 {
                return Err(StoreError::InvalidInput("from must be >= 0".into()));
            }
        }
        if let Some(t) = query.to_ms {
            if t < 0 {
                return Err(StoreError::InvalidInput("to must be >= 0".into()));
            }
        }
        if let (Some(f), Some(t)) = (query.from_ms, query.to_ms) {
            if f > t {
                return Err(StoreError::InvalidInput("require from <= to".into()));
            }
        }

        let email = match query.email.as_deref() {
            Some(e) => Some(normalize_email(e)?),
            None => None,
        };
        if let Some(ref did) = query.device_id {
            validate_device_id(did)?;
        }
        let device_id = query.device_id.as_deref();

        let domain_needle: Option<String> = match query.domain.as_deref() {
            Some(d) => {
                if d.chars().any(char::is_control) {
                    return Err(StoreError::InvalidInput(
                        "domain filter contains disallowed control characters".into(),
                    ));
                }
                let norm = d.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };

        let route_needle: Option<String> = match query.route.as_deref() {
            Some(r) => {
                if r.chars().any(char::is_control) {
                    return Err(StoreError::InvalidInput(
                        "route filter contains disallowed control characters".into(),
                    ));
                }
                let norm = r.trim().to_lowercase();
                if norm.is_empty() {
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };

        let route_key: Option<(String, bool)> = match query.route_key.as_deref() {
            Some(raw) => Some(
                serde_json::from_str(raw)
                    .map_err(|_| StoreError::InvalidInput("invalid routeKey filter".into()))?,
            ),
            None => None,
        };

        let rule_filter = sanitize_optional_filter_label("rule", query.rule.as_deref())?;
        let policy_filter = sanitize_optional_filter_label("policy", query.policy.as_deref())?;
        let outbound_filter = sanitize_optional_filter_label("outbound", query.outbound.as_deref())?;
        let network_filter = match query.network.as_deref() {
            Some(raw) => {
                if raw.chars().any(char::is_control) {
                    return Err(StoreError::InvalidInput(
                        "network filter contains disallowed control characters".into(),
                    ));
                }
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(sanitize_diagnostic_network(trimmed)?)
                }
            }
            None => None,
        };
        let status_filter = match query.status.as_deref() {
            Some(raw) => {
                if raw.chars().any(char::is_control) {
                    return Err(StoreError::InvalidInput(
                        "status filter contains disallowed control characters".into(),
                    ));
                }
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    // `success` is derived from a confirmed closed row, never stored.
                    Some(if trimmed.eq_ignore_ascii_case("success") {
                        "success".to_string()
                    } else {
                        sanitize_diagnostic_status(trimmed, true)?
                    })
                }
            }
            None => None,
        };
        let stage_filter = one_of_filter(
            query.stage.as_deref(),
            STAGES,
            "stage filter is not a known stage",
        )?;
        let reason_filter = one_of_filter(
            query.reason.as_deref(),
            REASONS,
            "reason filter is not a known reason",
        )?;
        let app_protocol_filter = one_of_filter(
            query.app_protocol.as_deref(),
            APP_PROTOCOLS,
            "appProtocol filter is not a known protocol",
        )?;
        let proxy_protocol_filter = match query.proxy_protocol.as_deref() {
            Some(raw) => Some(sanitize_proxy_protocol(raw).ok_or_else(|| {
                StoreError::InvalidInput(
                    "proxyProtocol filter is not a valid protocol identifier".into(),
                )
            })?),
            None => None,
        };
        if query.port == Some(0) {
            return Err(StoreError::InvalidInput(
                "port filter must be 1..=65535".into(),
            ));
        }

        // Ids are stored in canonical form, so normalise before the exact match.
        let connection_id_filter = query
            .connection_id
            .as_deref()
            .map(|raw| {
                Uuid::parse_str(raw)
                    .map(|id| id.hyphenated().to_string())
                    .map_err(|_| {
                        StoreError::InvalidInput("connectionId filter must be a valid UUID".into())
                    })
            })
            .transpose()?;

        let limit = query.limit.clamp(1, 500);
        let cursor: Option<PageCursor> = match query.cursor.as_deref() {
            Some(raw) => Some(
                serde_json::from_str(raw)
                    .map_err(|_| StoreError::InvalidInput("invalid cursor".into()))?,
            ),
            None => None,
        };
        let cutoff = now.saturating_sub(DIAGNOSTICS_RETENTION_MS);
        let empty = AdminConnectionsPage {
            total: 0,
            connections: Vec::new(),
            next_cursor: None,
        };
        let db = |e: rusqlite::Error| StoreError::Database(e.into());

        self.prune_diagnostics(cutoff)?;
        let mut reader = self.lock_reader()?;
        // One snapshot, so the total and the page agree.
        let conn = reader.transaction().map_err(db)?;

        // Only the conditions in use are written, so each can be answered by its index.
        let mut filter = SqlFilter::default();
        if let Some(from) = query.from_ms {
            filter.add("d.ended_at_ms >= ?", from);
        }
        if let Some(to) = query.to_ms {
            filter.add("d.ended_at_ms < ?", to);
        }
        if let Some(email) = email {
            let user_id: Option<i64> = conn
                .query_row("SELECT id FROM users WHERE email = ?1", [email], |r| r.get(0))
                .optional()
                .map_err(db)?;
            let Some(user_id) = user_id else {
                return Ok(empty);
            };
            filter.add("d.user_id = ?", user_id);
        }
        if let Some(device_id) = device_id {
            filter.add("d.device_id = ?", device_id.to_owned());
        }
        if let Some(needle) = domain_needle {
            filter.add("INSTR(d.domain, ?) > 0", needle);
        }
        for (clause, value) in [
            ("d.rule = ?", rule_filter),
            ("d.policy = ?", policy_filter),
            ("d.network = ?", network_filter),
        ] {
            if let Some(value) = value {
                filter.add(clause, value);
            }
        }
        // A closed row the engine confirmed counts as `success` and no longer as `closed`.
        match status_filter.as_deref() {
            Some("success") => filter.clauses.push(
                "d.status = 'closed' AND json_extract(d.detail_json, '$.success') = 1".into(),
            ),
            Some("closed") => filter.clauses.push(
                "d.status = 'closed' AND json_extract(d.detail_json, '$.success') IS NOT 1".into(),
            ),
            Some(status) => filter.add("d.status = ?", status.to_owned()),
            None => {}
        }
        for (clause, value) in [
            ("json_extract(d.detail_json, '$.stage') = ?", stage_filter),
            ("json_extract(d.detail_json, '$.reason') = ?", reason_filter),
            (
                "json_extract(d.detail_json, '$.appProtocol') = ?",
                app_protocol_filter,
            ),
        ] {
            if let Some(value) = value {
                filter.add(clause, value.to_owned());
            }
        }
        if let Some(protocol) = proxy_protocol_filter {
            filter.add("json_extract(d.detail_json, '$.proxyProtocol') = ?", protocol);
        }
        if let Some(port) = query.port {
            filter.add("json_extract(d.detail_json, '$.port') = ?", i64::from(port));
        }
        let by_id = connection_id_filter.is_some();
        if let Some(id) = connection_id_filter {
            filter.add("d.sample_id = ?", id);
        }

        let by_route =
            route_needle.is_some() || route_key.is_some() || outbound_filter.is_some();
        if by_route {
            let routes = matching_routes(&conn, |effective| {
                route_needle
                    .as_deref()
                    .is_none_or(|needle| route_matches_needle(&effective.path, needle))
                    && route_key.as_ref().is_none_or(|(label, unconfirmed)| {
                        effective.unconfirmed == *unconfirmed
                            && format_route_label(&effective.path) == *label
                    })
                    && outbound_filter.as_deref().is_none_or(|wanted| {
                        outbound_matches(effective.outbound.as_deref(), wanted)
                    })
            })
            .map_err(db)?;
            if routes.is_empty() {
                return Ok(empty);
            }
            let routes = serde_json::to_string(&routes)
                .map_err(|e| StoreError::Database(anyhow!("failed to encode routes: {e}")))?;
            filter.add(
                &format!("{ROUTE_SQL} IN (SELECT value FROM json_each(?))"),
                routes,
            );
        }

        // An id names a handful of rows at most; never let another index outrank it.
        let index = if by_id {
            "INDEXED BY idx_diag_conn_sample"
        } else if by_route {
            "INDEXED BY idx_diag_conn_route"
        } else {
            ""
        };
        let total: i64 = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM diagnostic_connections d {index} {}",
                    filter.where_sql()
                ),
                params_from_iter(&filter.args),
                |row| row.get(0),
            )
            .map_err(db)?;

        // Sorting a route's rows is cheap while they are few. When they are many, walking the
        // history newest first fills the page almost at once.
        let index = if by_route && !by_id && total > ROUTE_SORT_LIMIT {
            if let Some(clause) = filter.clauses.last_mut() {
                clause.insert(0, '+');
            }
            ""
        } else {
            index
        };

        if let Some((ended, received, sample, user, device)) = cursor {
            // The single-column bound lets the time index skip straight to the cursor.
            filter.add("d.ended_at_ms <= ?", ended);
            filter.clauses.push(
                "(d.ended_at_ms, d.received_at_ms, d.sample_id, d.user_id, d.device_id) \
                 < (?, ?, ?, ?, ?)"
                    .into(),
            );
            filter.args.extend([
                Value::from(ended),
                Value::from(received),
                Value::from(sample),
                Value::from(user),
                Value::from(device),
            ]);
        }
        let where_sql = filter.where_sql();
        // One extra row tells whether another page follows.
        filter.args.push(Value::from(limit as i64 + 1));
        filter
            .args
            .push(Value::from(i64::try_from(query.offset).unwrap_or(i64::MAX)));

        // CROSS JOIN keeps history as the outer loop, in index order.
        let mut stmt = conn
            .prepare(&format!(
                "SELECT u.email, d.device_id, d.started_at_ms, d.ended_at_ms,
                        d.domain, d.route_json, d.uploaded_bytes, d.downloaded_bytes,
                        d.rule, d.policy, d.outbound, d.network, d.status, d.latency_ms,
                        d.detail_json, d.sample_id, d.received_at_ms, d.user_id
                 FROM diagnostic_connections d {index}
                 CROSS JOIN users u ON u.id = d.user_id
                 {where_sql}
                 ORDER BY d.ended_at_ms DESC, d.received_at_ms DESC, d.sample_id DESC,
                          d.user_id DESC, d.device_id DESC
                 LIMIT ? OFFSET ?"
            ))
            .map_err(db)?;

        let rows = stmt
            .query_map(params_from_iter(&filter.args), |row| {
                let route_json: String = row.get(5)?;
                let route: Vec<String> = serde_json::from_str(&route_json).unwrap_or_default();
                let latency_ms = row
                    .get::<_, Option<i64>>(13)?
                    .and_then(|v| u64::try_from(v).ok());
                let detail = parse_detail(row.get(14)?);
                let row_out = AdminConnectionRow {
                    sample_id: row.get(15)?,
                    email: row.get(0)?,
                    device_id: row.get(1)?,
                    started_at_ms: row.get(2)?,
                    ended_at_ms: row.get(3)?,
                    domain: row.get(4)?,
                    route,
                    uploaded_bytes: row.get::<_, i64>(6)?.max(0) as u64,
                    downloaded_bytes: row.get::<_, i64>(7)?.max(0) as u64,
                    rule: row.get(8)?,
                    policy: row.get(9)?,
                    outbound: row.get(10)?,
                    network: row.get(11)?,
                    status: FlowDetail::admin_status(row.get(12)?, detail.as_ref()),
                    latency_ms,
                    detail,
                };
                Ok((row_out, row.get::<_, i64>(16)?, row.get::<_, i64>(17)?))
            })
            .map_err(db)?;

        let mut rows = rows.collect::<Result<Vec<_>, _>>().map_err(db)?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = match rows.last() {
            Some((last, received, user)) if more => Some(
                serde_json::to_string(&(
                    last.ended_at_ms,
                    received,
                    &last.sample_id,
                    user,
                    &last.device_id,
                ))
                .map_err(|e| StoreError::Database(anyhow!("failed to encode cursor: {e}")))?,
            ),
            _ => None,
        };

        Ok(AdminConnectionsPage {
            total: total.max(0) as u64,
            connections: rows.into_iter().map(|(row, _, _)| row).collect(),
            next_cursor,
        })
    }

    /// Fetch the persisted structured config draft, if any has been saved.
    pub fn get_config_draft(&self) -> Result<Option<DraftRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT version, draft_json, updated_at_ms FROM config_draft WHERE id = 1",
                [],
                |row| {
                    Ok(DraftRecord {
                        version: row.get::<_, i64>(0)?.max(0) as u64,
                        draft_json: row.get(1)?,
                        updated_at_ms: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;
        Ok(row)
    }

    /// Persist a structured config draft using strict optimistic locking on `expected_version`.
    /// When no draft has been saved yet, `expected_version` must be `0`.
    pub fn save_config_draft(
        &self,
        expected_version: u64,
        draft_json: &str,
    ) -> Result<DraftRecord, StoreError> {
        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let current_version: u64 = tx
            .query_row(
                "SELECT version FROM config_draft WHERE id = 1",
                [],
                |row| Ok(row.get::<_, i64>(0)?.max(0) as u64),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?
            .unwrap_or(0);

        if expected_version != current_version {
            return Err(StoreError::DraftConflict { current_version });
        }

        let new_version = current_version
            .checked_add(1)
            .ok_or_else(|| StoreError::Database(anyhow!("draft version overflow")))?;
        let new_version_i64 = i64::try_from(new_version)
            .map_err(|_| StoreError::Database(anyhow!("draft version exceeds i64")))?;

        tx.execute(
            "INSERT INTO config_draft (id, version, draft_json, updated_at_ms)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
               version = excluded.version,
               draft_json = excluded.draft_json,
               updated_at_ms = excluded.updated_at_ms",
            params![new_version_i64, draft_json, now],
        )
        .map_err(|e| StoreError::Database(e.into()))?;

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;

        Ok(DraftRecord {
            version: new_version,
            draft_json: draft_json.to_string(),
            updated_at_ms: now,
        })
    }

    /// Atomically verify saved draft `expected_version`, compile via `compile_fn`, verify all
    /// targeted accounts exist, and update each account's signed profile revision (+1) inside
    /// a single SQLite transaction.
    pub fn publish_saved_config<F>(
        &self,
        expected_version: u64,
        raw_emails: &[String],
        compile_fn: F,
    ) -> Result<usize, StoreError>
    where
        F: FnOnce(&str) -> Result<String, StoreError>,
    {
        if raw_emails.is_empty() {
            return Err(StoreError::InvalidInput(
                "emails list cannot be empty".into(),
            ));
        }

        let mut seen = std::collections::HashSet::with_capacity(raw_emails.len());
        let mut normalized_emails = Vec::with_capacity(raw_emails.len());
        for raw in raw_emails {
            let norm = normalize_email(raw)?;
            if seen.insert(norm.clone()) {
                normalized_emails.push(norm);
            }
        }

        let now = now_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.into()))?;

        let saved: Option<(u64, String)> = tx
            .query_row(
                "SELECT version, draft_json FROM config_draft WHERE id = 1",
                [],
                |row| Ok((row.get::<_, i64>(0)?.max(0) as u64, row.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.into()))?;

        let Some((current_version, draft_json)) = saved else {
            if expected_version != 0 {
                return Err(StoreError::DraftConflict { current_version: 0 });
            }
            return Err(StoreError::InvalidInput(
                "no saved configuration version to publish; save a configuration first".into(),
            ));
        };

        if expected_version != current_version {
            return Err(StoreError::DraftConflict { current_version });
        }

        let yaml = compile_fn(&draft_json)?;
        if yaml.trim().is_empty() {
            return Err(StoreError::InvalidInput("compiled YAML cannot be empty".into()));
        }

        let mut targets: Vec<i64> = Vec::with_capacity(normalized_emails.len());
        for email in &normalized_emails {
            let user_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM users WHERE email = ?1",
                    params![email],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Database(e.into()))?;
            let Some(uid) = user_id else {
                return Err(StoreError::UserNotFound(email.clone()));
            };
            targets.push(uid);
        }

        for user_id in &targets {
            let existing_rev: Option<i64> = tx
                .query_row(
                    "SELECT revision FROM profiles WHERE user_id = ?1",
                    params![user_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Database(e.into()))?;
            let new_rev = existing_rev.unwrap_or(0) + 1;
            tx.execute(
                "INSERT INTO profiles (user_id, revision, yaml, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user_id) DO UPDATE SET
                   revision = excluded.revision,
                   yaml = excluded.yaml,
                   updated_at_ms = excluded.updated_at_ms",
                params![user_id, new_rev, yaml, now],
            )
            .map_err(|e| StoreError::Database(e.into()))?;
        }

        tx.commit().map_err(|e| StoreError::Database(e.into()))?;
        Ok(targets.len())
    }
}

/// Everything `effective_route` reads of a row, as one value. It is indexed, so the distinct
/// routes of the whole history are found, and their rows selected, without reading the history.
/// `idx_diag_conn_route` only serves queries that spell the expression exactly like this.
/// `|| ''` drops the JSON subtype a writer's `json()` leaves on the text: with it the index would
/// hold a nested array where later reads compute a string, and be corrupt.
const ROUTE_SQL: &str = "json_array(route_json || '', outbound, \
     json_extract(detail_json, '$.routeState'), json_extract(detail_json, '$.node'), \
     json_extract(detail_json, '$.group'), json_extract(detail_json, '$.stage'))";

/// Above this many matches a route filter reads history in time order instead of sorting them.
const ROUTE_SORT_LIMIT: i64 = 50_000;

/// `(ended_at_ms, received_at_ms, sample_id, user_id, device_id)` of a page's last row: the sort
/// order of the connection history, unique per row.
type PageCursor = (i64, i64, String, i64, String);

/// A `WHERE` clause and its positional arguments.
#[derive(Default)]
struct SqlFilter {
    clauses: Vec<String>,
    args: Vec<Value>,
}

impl SqlFilter {
    fn add(&mut self, clause: &str, value: impl Into<Value>) {
        self.clauses.push(clause.to_owned());
        self.args.push(value.into());
    }

    fn where_sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        }
    }
}

/// The values of `ROUTE_SQL` whose effective route is `wanted`. Each distinct value is read and
/// judged once, however many rows share it.
fn matching_routes(
    conn: &Connection,
    wanted: impl Fn(&EffectiveRoute) -> bool,
) -> rusqlite::Result<Vec<String>> {
    type Route = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    // Each step seeks past the previous value in the index, skipping all rows that share it.
    let mut stmt = conn.prepare_cached(&format!(
        "WITH RECURSIVE routes(route) AS (
             SELECT MIN({ROUTE_SQL}) FROM diagnostic_connections
             UNION ALL
             SELECT (SELECT MIN({ROUTE_SQL}) FROM diagnostic_connections
                     WHERE {ROUTE_SQL} > routes.route)
             FROM routes WHERE routes.route IS NOT NULL
         )
         SELECT route FROM routes WHERE route IS NOT NULL"
    ))?;
    let mut rows = stmt.query([])?;
    let mut matching = Vec::new();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let Ok((route_json, outbound, route_state, node, group, stage)) =
            serde_json::from_str::<Route>(&key)
        else {
            continue;
        };
        let detail = FlowDetail {
            route_state,
            node,
            group,
            stage,
            ..FlowDetail::default()
        };
        let route = serde_json::from_str(&route_json).unwrap_or_default();
        if wanted(&effective_route(route, outbound.as_deref(), Some(&detail))) {
            matching.push(key);
        }
    }
    Ok(matching)
}

#[derive(Debug, Clone, Copy, Default)]
struct TrafficSum {
    uploaded: u64,
    downloaded: u64,
    count: i64,
}

impl TrafficSum {
    fn add(&mut self, other: Self) {
        self.uploaded = self.uploaded.saturating_add(other.uploaded);
        self.downloaded = self.downloaded.saturating_add(other.downloaded);
        self.count = self.count.saturating_add(other.count);
    }
}

/// Allocates `key` only the first time it is seen.
fn add_traffic(sums: &mut HashMap<String, TrafficSum>, key: &str, sum: TrafficSum) {
    match sums.get_mut(key) {
        Some(total) => total.add(sum),
        None => {
            sums.insert(key.to_owned(), sum);
        }
    }
}

/// Most bytes first, then most connections, then by key.
fn top_ten<K: Ord>(sums: HashMap<K, TrafficSum>) -> Vec<(K, TrafficSum)> {
    let mut ranked: Vec<(K, TrafficSum)> = sums.into_iter().collect();
    ranked.sort_by(|(key_a, a), (key_b, b)| {
        b.uploaded
            .saturating_add(b.downloaded)
            .cmp(&a.uploaded.saturating_add(a.downloaded))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| key_a.cmp(key_b))
    });
    ranked.truncate(10);
    ranked
}

/// The `WHERE` clause over `diagnostic_connections d`, naming only the filters the request has.
/// `?1 IS NULL OR ..` would stop SQLite seeking any index.
fn diagnostic_stats_filter<'a>(
    from_ms: &'a Option<i64>,
    to_ms: &'a Option<i64>,
    user_id: &'a Option<i64>,
    device_id: &'a Option<&str>,
) -> (String, Vec<&'a dyn ToSql>) {
    let mut terms: Vec<&str> = Vec::new();
    let mut values: Vec<&dyn ToSql> = Vec::new();
    if let Some(from) = from_ms {
        terms.push("d.ended_at_ms >= ?");
        values.push(from);
    }
    if let Some(to) = to_ms {
        terms.push("d.ended_at_ms < ?");
        values.push(to);
    }
    if let Some(user) = user_id {
        terms.push("d.user_id = ?");
        values.push(user);
    }
    if let Some(device) = device_id {
        // With a user and a time bound, `+` keeps the primary key from winning over
        // `idx_diag_conn_user_ended`, which would read the device's whole history.
        terms.push(if user_id.is_some() && (from_ms.is_some() || to_ms.is_some()) {
            "+d.device_id = ?"
        } else {
            "d.device_id = ?"
        });
        values.push(device);
    }
    let filter = if terms.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", terms.join(" AND "))
    };
    (filter, values)
}

/// Reads the `[routeState, stage, group, node]` array the statistics query extracts.
fn parse_route_fields(json: &str) -> Option<FlowDetail> {
    type Fields = (Option<String>, Option<String>, Option<String>, Option<String>);
    let (route_state, stage, group, node): Fields = serde_json::from_str(json).ok()?;
    Some(FlowDetail {
        route_state,
        stage,
        group,
        node,
        ..FlowDetail::default()
    })
}

fn parse_detail(json: Option<String>) -> Option<FlowDetail> {
    serde_json::from_str(&json?).ok()
}

fn one_of_filter<'a>(
    raw: Option<&'a str>,
    allowed: &[&str],
    message: &str,
) -> Result<Option<&'a str>, StoreError> {
    match raw {
        Some(value) if !allowed.contains(&value) => {
            Err(StoreError::InvalidInput(message.into()))
        }
        other => Ok(other),
    }
}

pub fn format_route_label(route: &[String]) -> String {
    if route.is_empty() {
        String::new()
    } else {
        route.join(" → ")
    }
}

/// Matches a hop, or a run of hops as stored (leaf first) or as shown (group first).
fn route_matches_needle(route: &[String], needle_lower: &str) -> bool {
    if route.iter().any(|hop| hop.to_lowercase().contains(needle_lower)) {
        return true;
    }
    let shown: Vec<&str> = route.iter().rev().map(String::as_str).collect();
    [" → ", " › ", ">", " "].iter().any(|separator| {
        route.join(separator).to_lowercase().contains(needle_lower)
            || shown.join(separator).to_lowercase().contains(needle_lower)
    })
}

fn init_schema(conn: &mut Connection) -> Result<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("failed to begin SQLite schema migration transaction")?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS profiles (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            revision INTEGER NOT NULL CHECK (revision >= 1),
            yaml TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            device_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_at_ms INTEGER NOT NULL,
            last_seen_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user_device
            ON sessions(user_id, device_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_active_token
            ON sessions(token_hash) WHERE revoked_at_ms IS NULL;

        CREATE TABLE IF NOT EXISTS reports (
            report_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            device_id TEXT NOT NULL,
            revision INTEGER NOT NULL,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms INTEGER NOT NULL,
            uploaded_bytes INTEGER NOT NULL,
            downloaded_bytes INTEGER NOT NULL,
            received_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_reports_user_device
            ON reports(user_id, device_id, received_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_reports_ended_at
            ON reports(ended_at_ms DESC);

        CREATE TABLE IF NOT EXISTS diagnostic_connections (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            device_id TEXT NOT NULL,
            sample_id TEXT NOT NULL,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms INTEGER NOT NULL,
            domain TEXT NOT NULL,
            uploaded_bytes INTEGER NOT NULL,
            downloaded_bytes INTEGER NOT NULL,
            route_json TEXT NOT NULL,
            received_at_ms INTEGER NOT NULL,
            rule TEXT,
            policy TEXT,
            outbound TEXT,
            network TEXT CHECK (network IS NULL OR network IN ('tcp', 'udp')),
            status TEXT CHECK (status IS NULL OR status IN ('active', 'closed', 'blocked', 'failed', 'timeout')),
            latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0),
            detail_json TEXT,
            PRIMARY KEY (user_id, device_id, sample_id)
        );

        CREATE INDEX IF NOT EXISTS idx_diag_conn_received_at
            ON diagnostic_connections(received_at_ms);
        CREATE INDEX IF NOT EXISTS idx_diag_conn_user_ended
            ON diagnostic_connections(user_id, ended_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_diag_conn_ended_at
            ON diagnostic_connections(ended_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_diag_conn_domain
            ON diagnostic_connections(domain);

        CREATE TABLE IF NOT EXISTS config_draft (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL CHECK (version >= 1),
            draft_json TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS device_info (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            device_id TEXT NOT NULL,
            info_json TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (user_id, device_id)
        );",
    )
    .context("failed to initialize SQLite schema")?;

    // Safe, idempotent migration from 1.2 `diagnostic_connections` schema.
    let existing_cols: HashSet<String> = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(diagnostic_connections)")
            .context("failed to inspect diagnostic_connections columns")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .context("failed to read diagnostic_connections columns")?;
        let mut cols = HashSet::new();
        for r in rows {
            cols.insert(r.context("failed to decode column name")?);
        }
        cols
    };

    const DIAG_MIGRATION_COLS: &[(&str, &str)] = &[
        ("rule", "ALTER TABLE diagnostic_connections ADD COLUMN rule TEXT"),
        ("policy", "ALTER TABLE diagnostic_connections ADD COLUMN policy TEXT"),
        ("outbound", "ALTER TABLE diagnostic_connections ADD COLUMN outbound TEXT"),
        (
            "network",
            "ALTER TABLE diagnostic_connections ADD COLUMN network TEXT CHECK (network IS NULL OR network IN ('tcp', 'udp'))",
        ),
        (
            "status",
            "ALTER TABLE diagnostic_connections ADD COLUMN status TEXT CHECK (status IS NULL OR status IN ('active', 'closed', 'blocked', 'failed', 'timeout'))",
        ),
        (
            "latency_ms",
            "ALTER TABLE diagnostic_connections ADD COLUMN latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0)",
        ),
        (
            "detail_json",
            "ALTER TABLE diagnostic_connections ADD COLUMN detail_json TEXT",
        ),
    ];

    for (col, ddl) in DIAG_MIGRATION_COLS {
        if !existing_cols.contains(*col) {
            tx.execute_batch(ddl)
                .with_context(|| format!("failed to add column diagnostic_connections.{col}"))?;
        }
    }

    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_diag_conn_status_ended
            ON diagnostic_connections(status, ended_at_ms DESC) WHERE status IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_diag_conn_network_ended
            ON diagnostic_connections(network, ended_at_ms DESC) WHERE network IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_diag_conn_rule_ended
            ON diagnostic_connections(rule, ended_at_ms DESC) WHERE rule IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_diag_conn_policy_ended
            ON diagnostic_connections(policy, ended_at_ms DESC) WHERE policy IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_diag_conn_outbound_ended
            ON diagnostic_connections(outbound, ended_at_ms DESC) WHERE outbound IS NOT NULL;",
    )
    .context("failed to create diagnostic_connections filter indexes")?;

    tx.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS idx_diag_conn_sample
            ON diagnostic_connections(sample_id);
         CREATE INDEX IF NOT EXISTS idx_diag_conn_route
            ON diagnostic_connections({ROUTE_SQL}, ended_at_ms DESC);"
    ))
    .context("failed to create diagnostic_connections lookup indexes")?;

    tx.execute_batch(compaction::COMPACTION_SCHEMA_SQL)
        .context("failed to initialize report compaction schema")?;

    tx.execute_batch(runtime_logs::SCHEMA_SQL)
        .context("failed to initialize runtime log schema")?;
    runtime_logs::migrate(&tx)?;

    let current_version: i64 = tx
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .context("failed to read SQLite user_version")?;
    if current_version < SCHEMA_VERSION {
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
            .context("failed to update SQLite user_version")?;
    }

    tx.commit()
        .context("failed to commit SQLite schema migration")?;
    Ok(())
}

fn read_device_info_tx(
    tx: &Transaction<'_>,
    user_id: i64,
    device_id: &str,
) -> Result<Option<DeviceInfo>, StoreError> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT info_json FROM device_info WHERE user_id = ?1 AND device_id = ?2",
            params![user_id, device_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Database(e.into()))?;
    Ok(raw.as_deref().and_then(deserialize_device_info))
}

fn upsert_device_info_tx(
    tx: &Transaction<'_>,
    user_id: i64,
    device_id: &str,
    incoming: &DeviceInfo,
    now: i64,
) -> Result<DeviceInfoWriteOutcome, StoreError> {
    let existing = read_device_info_tx(tx, user_id, device_id)?;
    let merged = match &existing {
        Some(prev) => {
            if prev.covers(incoming) {
                return Ok(DeviceInfoWriteOutcome::Unchanged(prev.clone()));
            }
            prev.merged_with(incoming)
        }
        None => incoming.clone(),
    };
    let Some(merged) = merged.into_non_empty() else {
        return Ok(DeviceInfoWriteOutcome::Unchanged(DeviceInfo::default()));
    };
    let info_json =
        serde_json::to_string(&merged).map_err(|e| StoreError::Database(e.into()))?;
    tx.execute(
        "INSERT INTO device_info (user_id, device_id, info_json, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(user_id, device_id) DO UPDATE SET
           info_json = excluded.info_json,
           updated_at_ms = excluded.updated_at_ms",
        params![user_id, device_id, info_json, now],
    )
    .map_err(|e| StoreError::Database(e.into()))?;
    Ok(DeviceInfoWriteOutcome::Updated(merged))
}

fn deserialize_device_info(raw: &str) -> Option<DeviceInfo> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    sanitize_device_info(&val)
}

/// Extract and sanitize optional client-reported device metadata from an untrusted JSON value.
/// Invalid types, unknown keys, disallowed control/bidi characters, empty strings, and overlong
/// fields are silently ignored so they never fail authentication or heartbeats.
pub fn sanitize_device_info(raw: &serde_json::Value) -> Option<DeviceInfo> {
    let obj = raw.as_object()?;
    let info = DeviceInfo {
        name: sanitize_device_info_field(obj.get("name"), MAX_DEVICE_INFO_NAME_CHARS),
        model: sanitize_device_info_field(obj.get("model"), MAX_DEVICE_INFO_MODEL_CHARS),
        model_id: sanitize_device_info_field(obj.get("modelId"), MAX_DEVICE_INFO_FIELD_CHARS),
        os: sanitize_device_info_field(obj.get("os"), MAX_DEVICE_INFO_FIELD_CHARS),
        os_version: sanitize_device_info_field(obj.get("osVersion"), MAX_DEVICE_INFO_FIELD_CHARS),
        arch: sanitize_device_info_field(obj.get("arch"), MAX_DEVICE_INFO_FIELD_CHARS),
        app_version: sanitize_device_info_field(obj.get("appVersion"), MAX_DEVICE_INFO_FIELD_CHARS),
    };
    info.into_non_empty()
}

fn sanitize_device_info_field(
    raw: Option<&serde_json::Value>,
    max_chars: usize,
) -> Option<String> {
    let s = raw?.as_str()?;
    if s.chars().any(is_disallowed_device_info_char) {
        return None;
    }
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_disallowed_device_info_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Best effort: a failed write only leaves `last_seen_at_ms` older.
fn touch_session(conn: &Connection, session_id: i64, last_seen: i64, now: i64) {
    if now.abs_diff(last_seen) >= LAST_SEEN_WRITE_INTERVAL_MS {
        let _ = conn.execute(
            "UPDATE sessions SET last_seen_at_ms = ?1 WHERE id = ?2",
            params![now, session_id],
        );
    }
}

fn resolve_user_id(conn: &Connection, email: &str) -> Result<Option<i64>, StoreError> {
    conn.query_row(
        "SELECT id FROM users WHERE email = ?1",
        params![email],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| StoreError::Database(e.into()))
}

pub fn normalize_email(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 254
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(StoreError::InvalidInput("invalid email address".into()));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(StoreError::InvalidInput("email must contain '@'".into()));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(StoreError::InvalidInput("invalid email address".into()));
    }
    Ok(trimmed)
}

pub fn validate_device_id(device_id: &str) -> Result<(), StoreError> {
    if device_id.is_empty() || device_id.len() > 128 {
        return Err(StoreError::InvalidInput(
            "deviceId must be 1..=128 characters".into(),
        ));
    }
    if !device_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StoreError::InvalidInput(
            "deviceId contains disallowed characters".into(),
        ));
    }
    Ok(())
}

/// Strictly validate and normalize a diagnostic target domain (hostname only:
/// no IP literal, no scheme, no port, no path/query/fragment/userinfo).
pub fn sanitize_diagnostic_domain(raw: &str) -> Result<String, StoreError> {
    if raw.is_empty() || !raw.is_ascii() {
        return Err(StoreError::InvalidInput(
            "domain must be a non-empty ASCII hostname".into(),
        ));
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b':' | b'/' | b'?' | b'#' | b'@' | b'%' | b'\\' | b'[' | b']'
            )
    }) {
        return Err(StoreError::InvalidInput(
            "domain must be a bare hostname without scheme, port, path, or control characters"
                .into(),
        ));
    }

    let lowered = raw.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(StoreError::InvalidInput(
            "domain length must be 1..=253 characters".into(),
        ));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(StoreError::InvalidInput(
            "domain must be a hostname, not an IP address".into(),
        ));
    }

    let mut has_alpha = false;
    let mut all_numeric_or_hex = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(StoreError::InvalidInput("invalid hostname label".into()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(StoreError::InvalidInput(
                "hostname label cannot start or end with '-'".into(),
            ));
        }
        let is_hex_label = label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut label_all_digits = true;
        for b in label.bytes() {
            if b.is_ascii_lowercase() {
                has_alpha = true;
                label_all_digits = false;
            } else if !b.is_ascii_digit() && b != b'-' {
                return Err(StoreError::InvalidInput(
                    "hostname contains disallowed characters".into(),
                ));
            } else if b == b'-' {
                label_all_digits = false;
            }
        }
        if !label_all_digits && !is_hex_label {
            all_numeric_or_hex = false;
        }
    }

    if !has_alpha {
        return Err(StoreError::InvalidInput(
            "domain must be a hostname, not a numeric address".into(),
        ));
    }
    if all_numeric_or_hex {
        return Err(StoreError::InvalidInput(
            "domain must be a hostname, not a hex address".into(),
        ));
    }

    Ok(trimmed.to_string())
}

fn is_raw_ip_literal(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || value.parse::<SocketAddr>().is_ok()
        || value
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<IpAddr>().is_ok())
}

/// Strictly validate and sanitize diagnostic route labels.
pub fn sanitize_diagnostic_route(raw: &[String]) -> Result<Vec<String>, StoreError> {
    if raw.len() > MAX_DIAGNOSTIC_ROUTE_HOPS {
        return Err(StoreError::InvalidInput(format!(
            "route exceeds maximum of {MAX_DIAGNOSTIC_ROUTE_HOPS} hops"
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    for label in raw {
        if label.chars().any(char::is_control) || label.contains("://") || label.contains('@') {
            return Err(StoreError::InvalidInput(
                "route label contains disallowed control, URL, or credential characters".into(),
            ));
        }
        let cleaned = label.trim();
        if cleaned.is_empty() || cleaned.chars().count() > MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS {
            return Err(StoreError::InvalidInput(format!(
                "route label must be 1..={MAX_DIAGNOSTIC_ROUTE_LABEL_CHARS} characters"
            )));
        }
        if is_raw_ip_literal(cleaned) {
            return Err(StoreError::InvalidInput(
                "route label must not be a raw IP address".into(),
            ));
        }
        out.push(cleaned.to_string());
    }
    Ok(out)
}

/// Strictly validate and sanitize an optional diagnostic metadata label (`rule`, `policy`, `outbound`).
pub fn sanitize_diagnostic_label(field: &str, raw: &str) -> Result<String, StoreError> {
    if raw.chars().any(char::is_control) || raw.contains("://") || raw.contains('@') {
        return Err(StoreError::InvalidInput(format!(
            "{field} contains disallowed control, URL, or credential characters"
        )));
    }
    let cleaned = raw.trim();
    if cleaned.is_empty() || cleaned.chars().count() > MAX_DIAGNOSTIC_LABEL_CHARS {
        return Err(StoreError::InvalidInput(format!(
            "{field} must be 1..={MAX_DIAGNOSTIC_LABEL_CHARS} characters"
        )));
    }
    if is_raw_ip_literal(cleaned) {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not be a raw IP address"
        )));
    }
    Ok(cleaned.to_string())
}

/// Validate and normalize a diagnostic network protocol (`tcp` or `udp`).
pub fn sanitize_diagnostic_network(raw: &str) -> Result<String, StoreError> {
    if raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "network contains disallowed control characters".into(),
        ));
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp".to_string()),
        "udp" => Ok("udp".to_string()),
        _ => Err(StoreError::InvalidInput(
            "network must be one of: tcp, udp".into(),
        )),
    }
}

/// Validate and normalize a diagnostic connection status.
///
/// When `allow_active` is `false` (HTTP `/v1/diagnostics` ingestion), only ended statuses
/// (`closed`, `blocked`, `failed`, `timeout`) are accepted. When `true` (query filters or live
/// snapshots), `active` is also accepted.
pub fn sanitize_diagnostic_status(raw: &str, allow_active: bool) -> Result<String, StoreError> {
    if raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "status contains disallowed control characters".into(),
        ));
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "closed" => Ok("closed".to_string()),
        "blocked" => Ok("blocked".to_string()),
        "failed" => Ok("failed".to_string()),
        "timeout" => Ok("timeout".to_string()),
        "active" if allow_active => Ok("active".to_string()),
        "active" => Err(StoreError::InvalidInput(
            "diagnostic connection status must be an ended status: closed, blocked, failed, timeout"
                .into(),
        )),
        _ if allow_active => Err(StoreError::InvalidInput(
            "status must be one of: active, closed, blocked, failed, timeout".into(),
        )),
        _ => Err(StoreError::InvalidInput(
            "diagnostic connection status must be an ended status: closed, blocked, failed, timeout"
                .into(),
        )),
    }
}

fn sanitize_optional_filter_label(
    field: &str,
    raw: Option<&str>,
) -> Result<Option<String>, StoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(format!(
            "{field} filter contains disallowed control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_DIAGNOSTIC_LABEL_CHARS {
        return Err(StoreError::InvalidInput(format!(
            "{field} filter must be 1..={MAX_DIAGNOSTIC_LABEL_CHARS} characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
