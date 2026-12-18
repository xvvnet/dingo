use std::collections::BTreeMap;

use anyhow::anyhow;
use rusqlite::{params, TransactionBehavior};

use super::{now_ms, Store, StoreError};

/// Raw aggregate reports are retained for 24 hours after receipt (`received_at_ms`).
pub const REPORT_RAW_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;
/// Minute-level report rollups are retained until the entire minute is at least 7 days old.
pub const REPORT_MINUTE_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Hour-level report rollups are retained until the entire hour is at least 90 days old.
pub const REPORT_HOUR_RETENTION_MS: i64 = 90 * 24 * 60 * 60 * 1000;
/// Deduplication tombstones for compacted raw `report_id`s are retained for 7 days after receipt
/// so offline/retry uploads after the 24h raw window do not double-count, while keeping storage bounded.
pub const REPORT_DEDUP_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub const REPORT_MINUTE_BUCKET_MS: i64 = 60 * 1000;
pub const REPORT_HOUR_BUCKET_MS: i64 = 60 * 60 * 1000;
pub const REPORT_DAY_BUCKET_MS: i64 = 24 * 60 * 60 * 1000;

/// Default number of source rows compacted per atomic SQLite write transaction.
pub const REPORT_COMPACTION_BATCH_SIZE: usize = 1_000;
/// Default cap on source rows compacted per tier during a single compaction/prune invocation.
pub const REPORT_COMPACTION_MAX_ROWS_PER_RUN: usize = 50_000;

pub(super) const TIER_MINUTE: i64 = 1;
pub(super) const TIER_HOUR: i64 = 2;
pub(super) const TIER_DAY: i64 = 3;

pub(super) const COMPACTION_SCHEMA_SQL: &str = "
    CREATE INDEX IF NOT EXISTS idx_reports_received_at
        ON reports(received_at_ms);
    CREATE INDEX IF NOT EXISTS idx_reports_user_ended
        ON reports(user_id, ended_at_ms DESC);

    CREATE TABLE IF NOT EXISTS report_rollups (
        tier INTEGER NOT NULL CHECK (tier IN (1, 2, 3)),
        bucket_start_ms INTEGER NOT NULL,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        report_count INTEGER NOT NULL CHECK (report_count >= 1),
        uploaded_bytes INTEGER NOT NULL CHECK (uploaded_bytes >= 0),
        downloaded_bytes INTEGER NOT NULL CHECK (downloaded_bytes >= 0),
        first_started_at_ms INTEGER NOT NULL,
        last_ended_at_ms INTEGER NOT NULL,
        PRIMARY KEY (tier, bucket_start_ms, user_id, device_id)
    );

    CREATE INDEX IF NOT EXISTS idx_report_rollups_user_device
        ON report_rollups(user_id, device_id, tier, bucket_start_ms);

    CREATE TABLE IF NOT EXISTS report_dedup (
        report_id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_report_dedup_expires_at
        ON report_dedup(expires_at_ms);
    CREATE INDEX IF NOT EXISTS idx_report_dedup_user_id
        ON report_dedup(user_id);
";

const UPSERT_ROLLUP_SQL: &str = "
    INSERT INTO report_rollups (
        tier, bucket_start_ms, user_id, device_id,
        report_count, uploaded_bytes, downloaded_bytes,
        first_started_at_ms, last_ended_at_ms
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    ON CONFLICT(tier, bucket_start_ms, user_id, device_id) DO UPDATE SET
        report_count = CASE
            WHEN report_count > 9223372036854775807 - excluded.report_count THEN 9223372036854775807
            ELSE report_count + excluded.report_count
        END,
        uploaded_bytes = CASE
            WHEN uploaded_bytes > 9223372036854775807 - excluded.uploaded_bytes THEN 9223372036854775807
            ELSE uploaded_bytes + excluded.uploaded_bytes
        END,
        downloaded_bytes = CASE
            WHEN downloaded_bytes > 9223372036854775807 - excluded.downloaded_bytes THEN 9223372036854775807
            ELSE downloaded_bytes + excluded.downloaded_bytes
        END,
        first_started_at_ms = MIN(first_started_at_ms, excluded.first_started_at_ms),
        last_ended_at_ms = MAX(last_ended_at_ms, excluded.last_ended_at_ms)
";

/// Summary of a single incremental report compaction run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportCompactionStats {
    pub raw_compacted: usize,
    pub minute_compacted: usize,
    pub hour_compacted: usize,
    pub dedup_pruned: usize,
    /// `true` if at least one tier or the dedup table still has eligible rows beyond the cap.
    pub has_more: bool,
}

#[derive(Debug, Clone, Copy)]
struct RollupAcc {
    report_count: i64,
    uploaded_bytes: i64,
    downloaded_bytes: i64,
    first_started_at_ms: i64,
    last_ended_at_ms: i64,
}

impl RollupAcc {
    fn new(
        report_count: i64,
        uploaded_bytes: i64,
        downloaded_bytes: i64,
        first_started_at_ms: i64,
        last_ended_at_ms: i64,
    ) -> Self {
        Self {
            report_count: report_count.max(1),
            uploaded_bytes: uploaded_bytes.max(0),
            downloaded_bytes: downloaded_bytes.max(0),
            first_started_at_ms,
            last_ended_at_ms,
        }
    }

    fn merge(&mut self, other: Self) {
        self.report_count = self.report_count.saturating_add(other.report_count);
        self.uploaded_bytes = self.uploaded_bytes.saturating_add(other.uploaded_bytes);
        self.downloaded_bytes = self.downloaded_bytes.saturating_add(other.downloaded_bytes);
        self.first_started_at_ms = self.first_started_at_ms.min(other.first_started_at_ms);
        self.last_ended_at_ms = self.last_ended_at_ms.max(other.last_ended_at_ms);
    }
}

struct RawRow {
    rowid: i64,
    report_id: String,
    user_id: i64,
    device_id: String,
    started_at_ms: i64,
    ended_at_ms: i64,
    uploaded_bytes: i64,
    downloaded_bytes: i64,
    received_at_ms: i64,
}

struct RollupRow {
    rowid: i64,
    bucket_start_ms: i64,
    user_id: i64,
    device_id: String,
    report_count: i64,
    uploaded_bytes: i64,
    downloaded_bytes: i64,
    first_started_at_ms: i64,
    last_ended_at_ms: i64,
}

pub(super) fn floor_bucket(ts: i64, bucket_ms: i64) -> i64 {
    ts.div_euclid(bucket_ms).saturating_mul(bucket_ms)
}

fn target_tier_for_ended_at(ended_at_ms: i64, minute_cutoff: i64, hour_cutoff: i64) -> (i64, i64) {
    let hour_bucket = floor_bucket(ended_at_ms, REPORT_HOUR_BUCKET_MS);
    if hour_bucket <= hour_cutoff {
        return (TIER_DAY, floor_bucket(ended_at_ms, REPORT_DAY_BUCKET_MS));
    }
    let minute_bucket = floor_bucket(ended_at_ms, REPORT_MINUTE_BUCKET_MS);
    if minute_bucket <= minute_cutoff {
        return (TIER_HOUR, hour_bucket);
    }
    (TIER_MINUTE, minute_bucket)
}

impl Store {
    /// Run one bounded incremental report compaction pass using the current wall clock.
    pub fn compact_reports(&self) -> Result<ReportCompactionStats, StoreError> {
        self.compact_reports_at(now_ms())
    }

    /// Run one bounded incremental report compaction pass at an explicit `now` timestamp (ms).
    ///
    /// Uses default batch size (`REPORT_COMPACTION_BATCH_SIZE`) and per-tier cap
    /// (`REPORT_COMPACTION_MAX_ROWS_PER_RUN`), releasing the SQLite connection lock between batches.
    pub fn compact_reports_at(&self, now: i64) -> Result<ReportCompactionStats, StoreError> {
        self.compact_reports_bounded(
            now,
            REPORT_COMPACTION_BATCH_SIZE,
            REPORT_COMPACTION_MAX_ROWS_PER_RUN,
        )
    }

    /// Run an incremental report compaction pass with explicit `batch_size` (rows per atomic
    /// transaction) and `max_rows_per_tier` (cap per tier / dedup table).
    ///
    /// Each raw report is moved into `report_rollups` (and deleted from `reports`) inside the same
    /// `IMMEDIATE` transaction, so interrupted runs or repeated retries never double-count or lose data.
    pub fn compact_reports_bounded(
        &self,
        now: i64,
        batch_size: usize,
        max_rows_per_tier: usize,
    ) -> Result<ReportCompactionStats, StoreError> {
        let batch_size = batch_size.max(1);
        let raw_cutoff = now.saturating_sub(REPORT_RAW_RETENTION_MS);
        let minute_cutoff = now
            .saturating_sub(REPORT_MINUTE_RETENTION_MS)
            .saturating_sub(REPORT_MINUTE_BUCKET_MS);
        let hour_cutoff = now
            .saturating_sub(REPORT_HOUR_RETENTION_MS)
            .saturating_sub(REPORT_HOUR_BUCKET_MS);

        let (raw_compacted, raw_more) = self.compact_raw_reports(
            now,
            raw_cutoff,
            minute_cutoff,
            hour_cutoff,
            batch_size,
            max_rows_per_tier,
        )?;
        let (minute_compacted, minute_more) = self.compact_rollup_tier(
            TIER_MINUTE,
            TIER_HOUR,
            REPORT_HOUR_BUCKET_MS,
            minute_cutoff,
            batch_size,
            max_rows_per_tier,
        )?;
        let (hour_compacted, hour_more) = self.compact_rollup_tier(
            TIER_HOUR,
            TIER_DAY,
            REPORT_DAY_BUCKET_MS,
            hour_cutoff,
            batch_size,
            max_rows_per_tier,
        )?;
        let (dedup_pruned, dedup_more) =
            self.prune_expired_report_dedup(now, batch_size, max_rows_per_tier)?;

        Ok(ReportCompactionStats {
            raw_compacted,
            minute_compacted,
            hour_compacted,
            dedup_pruned,
            has_more: raw_more || minute_more || hour_more || dedup_more,
        })
    }

    fn compact_raw_reports(
        &self,
        now: i64,
        raw_cutoff: i64,
        minute_cutoff: i64,
        hour_cutoff: i64,
        batch_size: usize,
        max_rows: usize,
    ) -> Result<(usize, bool), StoreError> {
        let mut total = 0usize;
        let mut exhausted = false;

        while total < max_rows {
            let limit = (max_rows - total).min(batch_size);
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| StoreError::Database(e.into()))?;

            let rows = {
                let mut stmt = tx
                    .prepare(
                        "SELECT rowid, report_id, user_id, device_id,
                                started_at_ms, ended_at_ms,
                                uploaded_bytes, downloaded_bytes, received_at_ms
                         FROM reports
                         WHERE received_at_ms < ?1
                         ORDER BY received_at_ms ASC, rowid ASC
                         LIMIT ?2",
                    )
                    .map_err(|e| StoreError::Database(e.into()))?;
                let mapped = stmt
                    .query_map(params![raw_cutoff, limit_i64], |row| {
                        Ok(RawRow {
                            rowid: row.get(0)?,
                            report_id: row.get(1)?,
                            user_id: row.get(2)?,
                            device_id: row.get(3)?,
                            started_at_ms: row.get(4)?,
                            ended_at_ms: row.get(5)?,
                            uploaded_bytes: row.get(6)?,
                            downloaded_bytes: row.get(7)?,
                            received_at_ms: row.get(8)?,
                        })
                    })
                    .map_err(|e| StoreError::Database(e.into()))?;
                let mut buf = Vec::with_capacity(limit.min(1024));
                for r in mapped {
                    buf.push(r.map_err(|e| StoreError::Database(e.into()))?);
                }
                buf
            };

            let batch_len = rows.len();
            if batch_len == 0 {
                tx.commit().map_err(|e| StoreError::Database(e.into()))?;
                exhausted = true;
                break;
            }

            let mut grouped: BTreeMap<(i64, i64, i64, String), RollupAcc> = BTreeMap::new();
            for row in &rows {
                let (tier, bucket_start_ms) =
                    target_tier_for_ended_at(row.ended_at_ms, minute_cutoff, hour_cutoff);
                let acc = RollupAcc::new(
                    1,
                    row.uploaded_bytes,
                    row.downloaded_bytes,
                    row.started_at_ms,
                    row.ended_at_ms,
                );
                let key = (tier, bucket_start_ms, row.user_id, row.device_id.clone());
                grouped
                    .entry(key)
                    .and_modify(|existing| existing.merge(acc))
                    .or_insert(acc);
            }

            {
                let mut upsert = tx
                    .prepare_cached(UPSERT_ROLLUP_SQL)
                    .map_err(|e| StoreError::Database(e.into()))?;
                for ((tier, bucket_start_ms, user_id, device_id), acc) in &grouped {
                    upsert
                        .execute(params![
                            tier,
                            bucket_start_ms,
                            user_id,
                            device_id,
                            acc.report_count,
                            acc.uploaded_bytes,
                            acc.downloaded_bytes,
                            acc.first_started_at_ms,
                            acc.last_ended_at_ms
                        ])
                        .map_err(|e| StoreError::Database(e.into()))?;
                }
            }

            {
                let mut insert_dedup = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO report_dedup (
                             report_id, user_id, device_id, expires_at_ms
                         ) VALUES (?1, ?2, ?3, ?4)",
                    )
                    .map_err(|e| StoreError::Database(e.into()))?;
                let mut delete_raw = tx
                    .prepare_cached("DELETE FROM reports WHERE rowid = ?1")
                    .map_err(|e| StoreError::Database(e.into()))?;

                for row in &rows {
                    let expires_at = row.received_at_ms.saturating_add(REPORT_DEDUP_RETENTION_MS);
                    if expires_at > now {
                        insert_dedup
                            .execute(params![
                                row.report_id,
                                row.user_id,
                                row.device_id,
                                expires_at
                            ])
                            .map_err(|e| StoreError::Database(e.into()))?;
                    }
                    let deleted = delete_raw
                        .execute(params![row.rowid])
                        .map_err(|e| StoreError::Database(e.into()))?;
                    if deleted != 1 {
                        return Err(StoreError::Database(anyhow!(
                            "expected to delete 1 raw report rowid {}, deleted {}",
                            row.rowid,
                            deleted
                        )));
                    }
                }
            }

            tx.commit().map_err(|e| StoreError::Database(e.into()))?;
            total += batch_len;

            if batch_len < limit {
                exhausted = true;
                break;
            }
        }

        if exhausted {
            return Ok((total, false));
        }

        let conn = self.lock_conn()?;
        let has_more: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM reports WHERE received_at_ms < ?1 LIMIT 1)",
                params![raw_cutoff],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| StoreError::Database(e.into()))?
            != 0;
        Ok((total, has_more))
    }

    fn compact_rollup_tier(
        &self,
        from_tier: i64,
        to_tier: i64,
        to_bucket_ms: i64,
        cutoff: i64,
        batch_size: usize,
        max_rows: usize,
    ) -> Result<(usize, bool), StoreError> {
        let mut total = 0usize;
        let mut exhausted = false;

        while total < max_rows {
            let limit = (max_rows - total).min(batch_size);
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| StoreError::Database(e.into()))?;

            let rows = {
                let mut stmt = tx
                    .prepare(
                        "SELECT rowid, bucket_start_ms, user_id, device_id,
                                report_count, uploaded_bytes, downloaded_bytes,
                                first_started_at_ms, last_ended_at_ms
                         FROM report_rollups
                         WHERE tier = ?1 AND bucket_start_ms <= ?2
                         ORDER BY bucket_start_ms ASC, user_id ASC, device_id ASC
                         LIMIT ?3",
                    )
                    .map_err(|e| StoreError::Database(e.into()))?;
                let mapped = stmt
                    .query_map(params![from_tier, cutoff, limit_i64], |row| {
                        Ok(RollupRow {
                            rowid: row.get(0)?,
                            bucket_start_ms: row.get(1)?,
                            user_id: row.get(2)?,
                            device_id: row.get(3)?,
                            report_count: row.get(4)?,
                            uploaded_bytes: row.get(5)?,
                            downloaded_bytes: row.get(6)?,
                            first_started_at_ms: row.get(7)?,
                            last_ended_at_ms: row.get(8)?,
                        })
                    })
                    .map_err(|e| StoreError::Database(e.into()))?;
                let mut buf = Vec::with_capacity(limit.min(1024));
                for r in mapped {
                    buf.push(r.map_err(|e| StoreError::Database(e.into()))?);
                }
                buf
            };

            let batch_len = rows.len();
            if batch_len == 0 {
                tx.commit().map_err(|e| StoreError::Database(e.into()))?;
                exhausted = true;
                break;
            }

            let mut grouped: BTreeMap<(i64, i64, String), RollupAcc> = BTreeMap::new();
            for row in &rows {
                let target_bucket = floor_bucket(row.bucket_start_ms, to_bucket_ms);
                let acc = RollupAcc::new(
                    row.report_count,
                    row.uploaded_bytes,
                    row.downloaded_bytes,
                    row.first_started_at_ms,
                    row.last_ended_at_ms,
                );
                let key = (target_bucket, row.user_id, row.device_id.clone());
                grouped
                    .entry(key)
                    .and_modify(|existing| existing.merge(acc))
                    .or_insert(acc);
            }

            {
                let mut upsert = tx
                    .prepare_cached(UPSERT_ROLLUP_SQL)
                    .map_err(|e| StoreError::Database(e.into()))?;
                for ((bucket_start_ms, user_id, device_id), acc) in &grouped {
                    upsert
                        .execute(params![
                            to_tier,
                            bucket_start_ms,
                            user_id,
                            device_id,
                            acc.report_count,
                            acc.uploaded_bytes,
                            acc.downloaded_bytes,
                            acc.first_started_at_ms,
                            acc.last_ended_at_ms
                        ])
                        .map_err(|e| StoreError::Database(e.into()))?;
                }
            }

            {
                let mut delete_src = tx
                    .prepare_cached("DELETE FROM report_rollups WHERE rowid = ?1")
                    .map_err(|e| StoreError::Database(e.into()))?;
                for row in &rows {
                    let deleted = delete_src
                        .execute(params![row.rowid])
                        .map_err(|e| StoreError::Database(e.into()))?;
                    if deleted != 1 {
                        return Err(StoreError::Database(anyhow!(
                            "expected to delete 1 rollup rowid {}, deleted {}",
                            row.rowid,
                            deleted
                        )));
                    }
                }
            }

            tx.commit().map_err(|e| StoreError::Database(e.into()))?;
            total += batch_len;

            if batch_len < limit {
                exhausted = true;
                break;
            }
        }

        if exhausted {
            return Ok((total, false));
        }

        let conn = self.lock_conn()?;
        let has_more: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM report_rollups
                     WHERE tier = ?1 AND bucket_start_ms <= ?2
                     LIMIT 1
                 )",
                params![from_tier, cutoff],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| StoreError::Database(e.into()))?
            != 0;
        Ok((total, has_more))
    }

    fn prune_expired_report_dedup(
        &self,
        now: i64,
        batch_size: usize,
        max_rows: usize,
    ) -> Result<(usize, bool), StoreError> {
        let mut total = 0usize;
        let mut exhausted = false;

        while total < max_rows {
            let limit = (max_rows - total).min(batch_size);
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| StoreError::Database(e.into()))?;
            let deleted = tx
                .execute(
                    "DELETE FROM report_dedup
                     WHERE rowid IN (
                         SELECT rowid FROM report_dedup
                         WHERE expires_at_ms <= ?1
                         ORDER BY expires_at_ms ASC
                         LIMIT ?2
                     )",
                    params![now, limit_i64],
                )
                .map_err(|e| StoreError::Database(e.into()))?;
            tx.commit().map_err(|e| StoreError::Database(e.into()))?;
            total += deleted;

            if deleted < limit {
                exhausted = true;
                break;
            }
        }

        if exhausted {
            return Ok((total, false));
        }

        let conn = self.lock_conn()?;
        let has_more: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM report_dedup WHERE expires_at_ms <= ?1 LIMIT 1)",
                params![now],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|e| StoreError::Database(e.into()))?
            != 0;
        Ok((total, has_more))
    }
}
