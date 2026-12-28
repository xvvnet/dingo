use rusqlite::{params, Connection};
use tempfile::TempDir;
use uuid::Uuid;

use dingo_server::store::{
    sanitize_diagnostic_domain, sanitize_diagnostic_label, sanitize_diagnostic_network,
    sanitize_diagnostic_route, sanitize_diagnostic_status, ConnectionsQuery,
    DiagnosticConnectionInput, ReportInput, ReportInsertOutcome, StatsQuery, Store, StoreError,
    DIAGNOSTICS_RETENTION_MS, REPORT_DAY_BUCKET_MS, REPORT_DEDUP_RETENTION_MS,
    REPORT_HOUR_BUCKET_MS, REPORT_HOUR_RETENTION_MS, REPORT_MINUTE_BUCKET_MS,
    REPORT_MINUTE_RETENTION_MS, REPORT_RAW_RETENTION_MS,
};

fn raw_conn(store: &Store) -> Connection {
    Connection::open(store.db_path()).expect("open raw sqlite connection")
}

fn count_raw_reports(store: &Store) -> i64 {
    raw_conn(store)
        .query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0))
        .unwrap()
}

fn count_rollups(store: &Store, tier: i64) -> i64 {
    raw_conn(store)
        .query_row(
            "SELECT COUNT(*) FROM report_rollups WHERE tier = ?1",
            params![tier],
            |r| r.get(0),
        )
        .unwrap()
}

fn count_dedup(store: &Store) -> i64 {
    raw_conn(store)
        .query_row("SELECT COUNT(*) FROM report_dedup", [], |r| r.get(0))
        .unwrap()
}

fn make_report(
    report_id: impl Into<String>,
    user_id: i64,
    device_id: &str,
    started_at_ms: i64,
    ended_at_ms: i64,
    uploaded_bytes: u64,
    downloaded_bytes: u64,
) -> ReportInput {
    ReportInput {
        report_id: report_id.into(),
        user_id,
        device_id: device_id.to_string(),
        revision: 1,
        started_at_ms,
        ended_at_ms,
        uploaded_bytes,
        downloaded_bytes,
    }
}

fn make_diag(domain: &str, started_at_ms: i64, ended_at_ms: i64) -> DiagnosticConnectionInput {
    DiagnosticConnectionInput {
        sample_id: Uuid::new_v4().to_string(),
        started_at_ms,
        ended_at_ms,
        domain: domain.to_string(),
        uploaded_bytes: 100,
        downloaded_bytes: 250,
        route: vec!["HK-01".to_string(), "EXIT".to_string()],
        ..Default::default()
    }
}

/// Base timestamp aligned to an exact UTC day boundary (well above 90d so subtractions stay positive).
const BASE_DAY: i64 = 500 * REPORT_DAY_BUCKET_MS;

#[test]
fn upgrade_from_1_2_schema_preserves_data_and_compacts_legacy_reports() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("dingo.db");

    let now = BASE_DAY;
    let raw_ts = now - 60 * 60 * 1000; // 1h ago -> stays raw
    let min_ts = now - 2 * REPORT_DAY_BUCKET_MS + 10_000; // 2d ago -> minute
    let hour_ts = now - 10 * REPORT_DAY_BUCKET_MS + 10_000; // 10d ago -> hour
    let day_ts = now - 100 * REPORT_DAY_BUCKET_MS + 10_000; // 100d ago -> day

    // Build an exact Dingo 1.2 schema without the new 1.3 columns or compaction tables.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE profiles (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL CHECK (revision >= 1),
                yaml TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at_ms INTEGER NOT NULL,
                last_seen_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER
            );
            CREATE TABLE reports (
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
            CREATE TABLE diagnostic_connections (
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
                PRIMARY KEY (user_id, device_id, sample_id)
            );
            CREATE TABLE config_draft (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL CHECK (version >= 1),
                draft_json TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO users (id, email, password_hash, disabled, created_at_ms, updated_at_ms)
             VALUES (1, 'legacy@example.com', '$argon2id$stub', 0, 1, 1)",
            [],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO diagnostic_connections (
                user_id, device_id, sample_id, started_at_ms, ended_at_ms,
                domain, uploaded_bytes, downloaded_bytes, route_json, received_at_ms
             ) VALUES (1, 'dev-1', ?1, ?2, ?3, 'legacy.example.com', 10, 20, '[\"DIRECT\"]', ?3)",
            params![Uuid::new_v4().to_string(), raw_ts - 5_000, raw_ts],
        )
        .unwrap();

        for (i, ts) in [raw_ts, min_ts, hour_ts, day_ts].into_iter().enumerate() {
            conn.execute(
                "INSERT INTO reports (
                    report_id, user_id, device_id, revision,
                    started_at_ms, ended_at_ms, uploaded_bytes, downloaded_bytes, received_at_ms
                 ) VALUES (?1, 1, 'dev-1', 1, ?2, ?3, ?4, ?5, ?3)",
                params![
                    Uuid::new_v4().to_string(),
                    ts - 1_000,
                    ts,
                    (i as i64 + 1) * 100,
                    (i as i64 + 1) * 200
                ],
            )
            .unwrap();
        }
    }

    // Open with 1.3 Store -> migrates safely.
    let store = Store::open(&db_path).expect("migrate 1.2 DB");
    let version: i64 = raw_conn(&store)
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert!(version >= 2);

    // Re-opening is completely idempotent.
    let store = Store::open(&db_path).expect("re-open migrated DB");

    // Legacy diagnostic row is preserved with NULL optional fields.
    let page = store
        .list_admin_connections(
            &ConnectionsQuery {
                limit: 50,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(page.total, 1);
    let row = &page.connections[0];
    assert_eq!(row.domain, "legacy.example.com");
    assert_eq!(row.rule, None);
    assert_eq!(row.policy, None);
    assert_eq!(row.outbound, None);
    assert_eq!(row.network, None);
    assert_eq!(row.status, None);
    assert_eq!(row.latency_ms, None);

    // Filtering by a new field excludes legacy NULL rows.
    let filtered = store
        .list_admin_connections(
            &ConnectionsQuery {
                status: Some("closed".into()),
                limit: 50,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(filtered.total, 0);

    let before_summary = store.summarize_reports(None, None).unwrap();
    assert_eq!(before_summary.len(), 1);
    assert_eq!(before_summary[0].report_count, 4);
    assert_eq!(before_summary[0].total_uploaded_bytes, 1000);
    assert_eq!(before_summary[0].total_downloaded_bytes, 2000);

    // Compact -> each legacy report goes directly to its target tier.
    let stats = store.compact_reports_at(now).unwrap();
    assert_eq!(stats.raw_compacted, 3);
    assert_eq!(stats.minute_compacted, 0);
    assert_eq!(stats.hour_compacted, 0);
    assert!(!stats.has_more);

    assert_eq!(count_raw_reports(&store), 1);
    assert_eq!(count_rollups(&store, 1), 1);
    assert_eq!(count_rollups(&store, 2), 1);
    assert_eq!(count_rollups(&store, 3), 1);
    // Only the 2d-old report gets a dedup tombstone (10d and 100d are already past 7d retention).
    assert_eq!(count_dedup(&store), 1);

    let after_summary = store.summarize_reports(None, None).unwrap();
    assert_eq!(after_summary[0].report_count, 4);
    assert_eq!(after_summary[0].total_uploaded_bytes, 1000);
    assert_eq!(after_summary[0].total_downloaded_bytes, 2000);
    assert_eq!(
        after_summary[0].first_started_at_ms,
        before_summary[0].first_started_at_ms
    );
    assert_eq!(
        after_summary[0].last_ended_at_ms,
        before_summary[0].last_ended_at_ms
    );
}

#[test]
fn diagnostic_optional_fields_validation_and_privacy() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("val@example.com", "$argon2id$stub").unwrap();
    let now = BASE_DAY;

    // Valid full sample + zero latency (distinct from None) + uppercase network/status normalization.
    let mut full = make_diag("API.Example.COM.", now - 2_000, now - 1_000);
    full.rule = Some("  DOMAIN-SUFFIX,example.com  ".into());
    full.policy = Some("Proxy".into());
    full.outbound = Some("HK-01".into());
    full.network = Some("UDP".into());
    full.status = Some("Timeout".into());
    full.latency_ms = Some(0);

    let mut minimal = make_diag("example.org", now - 3_000, now - 2_500);
    minimal.route = vec![];

    let outcome = store
        .record_diagnostics_at(user.id, "dev-1", &[full.clone(), minimal], now)
        .unwrap();
    assert_eq!(outcome.accepted, 2);
    assert_eq!(outcome.duplicates, 0);

    // Duplicate sample_id is ignored.
    let dup = store
        .record_diagnostics_at(user.id, "dev-1", &[full], now)
        .unwrap();
    assert_eq!(dup.accepted, 0);
    assert_eq!(dup.duplicates, 1);

    let page = store
        .list_admin_connections(
            &ConnectionsQuery {
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(page.total, 2);
    let newest = &page.connections[0];
    assert_eq!(newest.domain, "api.example.com");
    assert_eq!(newest.rule.as_deref(), Some("DOMAIN-SUFFIX,example.com"));
    assert_eq!(newest.policy.as_deref(), Some("Proxy"));
    assert_eq!(newest.outbound.as_deref(), Some("HK-01"));
    assert_eq!(newest.network.as_deref(), Some("udp"));
    assert_eq!(newest.status.as_deref(), Some("timeout"));
    assert_eq!(newest.latency_ms, Some(0));

    let older = &page.connections[1];
    assert_eq!(older.latency_ms, None);
    assert_eq!(older.status, None);
    assert_eq!(older.network, None);

    // Reject "active" on write (diagnostics are ended samples only).
    let mut active = make_diag("example.com", now - 10, now);
    active.status = Some("active".into());
    assert!(matches!(
        store.record_diagnostics_at(user.id, "dev-1", &[active], now),
        Err(StoreError::InvalidInput(_))
    ));

    // Reject invalid network and status values.
    assert!(sanitize_diagnostic_network("icmp").is_err());
    assert!(sanitize_diagnostic_network("").is_err());
    assert!(sanitize_diagnostic_network("tcp\n").is_err());
    assert!(sanitize_diagnostic_status("active", false).is_err());
    assert_eq!(sanitize_diagnostic_status("ACTIVE", true).unwrap(), "active");
    assert!(sanitize_diagnostic_status("ok", true).is_err());

    // Reject raw IPs, URLs, credentials, control chars, empty, and overly long labels.
    for bad in [
        "",
        "   ",
        "bad\nlabel",
        "https://example.com",
        "user@host",
        "1.2.3.4",
        "1.2.3.4:443",
        "::1",
        "[::1]",
        "[::1]:443",
    ] {
        assert!(
            sanitize_diagnostic_label("outbound", bad).is_err(),
            "expected label {bad:?} to be rejected"
        );
    }
    let too_long = "a".repeat(129);
    assert!(sanitize_diagnostic_label("rule", &too_long).is_err());
    assert!(sanitize_diagnostic_label("rule", &"a".repeat(128)).is_ok());

    // Reject latency_ms > i64::MAX.
    let mut huge_latency = make_diag("example.com", now - 10, now);
    huge_latency.latency_ms = Some(u64::MAX);
    assert!(matches!(
        store.record_diagnostics_at(user.id, "dev-1", &[huge_latency], now),
        Err(StoreError::InvalidInput(_))
    ));

    // Domain privacy: reject mixed-radix hex and numeric/IP literals, allow real domains.
    for bad_domain in ["127.0.0.1", "0177.0.0.1", "0x7f000001", "0x7f.0.0.1", "127.0x0.0.1"] {
        assert!(
            sanitize_diagnostic_domain(bad_domain).is_err(),
            "expected domain {bad_domain:?} to be rejected"
        );
    }
    assert_eq!(sanitize_diagnostic_domain("0x1.example.com").unwrap(), "0x1.example.com");

    // Route privacy: reject bracketed IPv6 as well.
    assert!(sanitize_diagnostic_route(&["[::1]".into()]).is_err());
}

#[test]
fn connections_exact_filtering_works_with_and_without_route_filter() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("flt@example.com", "$argon2id$stub").unwrap();
    let now = BASE_DAY;

    let mut c1 = make_diag("a.example.com", now - 400, now - 300);
    c1.route = vec!["HK-01".into(), "EXIT".into()];
    c1.rule = Some("DOMAIN-SUFFIX,example.com".into());
    c1.policy = Some("Proxy".into());
    c1.outbound = Some("HK-01".into());
    c1.network = Some("tcp".into());
    c1.status = Some("closed".into());
    c1.latency_ms = Some(25);

    let mut c2 = make_diag("b.example.com", now - 300, now - 200);
    c2.route = vec!["JP-01".into()];
    c2.rule = Some("DOMAIN-SUFFIX,example.com".into());
    c2.policy = Some("Proxy".into());
    c2.outbound = Some("JP-01".into());
    c2.network = Some("udp".into());
    c2.status = Some("blocked".into());
    c2.latency_ms = None;

    let mut c3 = make_diag("c.example.com", now - 200, now - 100);
    c3.route = vec!["HK-01".into()];
    c3.rule = Some("MATCH".into());
    c3.policy = Some("Direct".into());
    c3.outbound = Some("DIRECT".into());
    c3.network = Some("tcp".into());
    c3.status = Some("failed".into());
    c3.latency_ms = Some(120);

    // Legacy row with all optional fields None.
    let mut c4 = make_diag("d.example.com", now - 100, now);
    c4.route = vec!["HK-01".into()];

    store
        .record_diagnostics_at(user.id, "dev-1", &[c1, c2, c3, c4], now)
        .unwrap();

    // Without route filter: exact match on rule, policy, outbound, network, status.
    let res = store
        .list_admin_connections(
            &ConnectionsQuery {
                rule: Some("DOMAIN-SUFFIX,example.com".into()),
                policy: Some("Proxy".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(res.total, 2);

    // Partial rule string does NOT match (exact match required).
    let partial = store
        .list_admin_connections(
            &ConnectionsQuery {
                rule: Some("DOMAIN-SUFFIX".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(partial.total, 0);

    // Outbound + network + status exact filter.
    let exact = store
        .list_admin_connections(
            &ConnectionsQuery {
                outbound: Some("JP-01".into()),
                network: Some("UDP".into()),
                status: Some("blocked".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(exact.total, 1);
    assert_eq!(exact.connections[0].domain, "b.example.com");

    // With route filter (exercises the in-memory route_matches_needle branch).
    let with_route = store
        .list_admin_connections(
            &ConnectionsQuery {
                route: Some("hk-01".into()),
                network: Some("tcp".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(with_route.total, 2);
    assert_eq!(with_route.connections[0].domain, "c.example.com");
    assert_eq!(with_route.connections[1].domain, "a.example.com");

    // With route + status filter.
    let with_route_status = store
        .list_admin_connections(
            &ConnectionsQuery {
                route: Some("hk-01".into()),
                status: Some("closed".into()),
                outbound: Some("HK-01".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(with_route_status.total, 1);
    assert_eq!(with_route_status.connections[0].domain, "a.example.com");
    assert_eq!(with_route_status.connections[0].latency_ms, Some(25));

    // status=active on query returns empty cleanly (does not error).
    let active_q = store
        .list_admin_connections(
            &ConnectionsQuery {
                status: Some("active".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(active_q.total, 0);

    // Invalid filter values return InvalidInput.
    assert!(matches!(
        store.list_admin_connections(
            &ConnectionsQuery {
                status: Some("bogus".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        ),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.list_admin_connections(
            &ConnectionsQuery {
                network: Some("quic".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        ),
        Err(StoreError::InvalidInput(_))
    ));

    // Empty/whitespace filters are treated as omitted.
    let empty_filters = store
        .list_admin_connections(
            &ConnectionsQuery {
                rule: Some("   ".into()),
                network: Some("".into()),
                status: Some(" ".into()),
                limit: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(empty_filters.total, 4);
}

#[test]
fn report_compaction_respects_exact_period_boundaries() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("bnd@example.com", "$argon2id$stub").unwrap();
    let now = BASE_DAY;

    // 1. Raw 24h boundary: exact `now - 24h` stays raw; `now - 24h - 1` compacts to minute.
    let raw_keep_ts = now - REPORT_RAW_RETENTION_MS;
    let raw_drop_ts = now - REPORT_RAW_RETENTION_MS - 1;
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-raw-keep", raw_keep_ts, raw_keep_ts, 10, 20),
            raw_keep_ts,
        )
        .unwrap();
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-raw-drop", raw_drop_ts, raw_drop_ts, 30, 40),
            raw_drop_ts,
        )
        .unwrap();

    // 2. Minute 7d boundary:
    //    bucket `[now - 7d, now - 7d + 1m)` is NOT yet 7d old -> stays minute.
    //    bucket `[now - 7d - 1m, now - 7d)` ends at `now - 7d` -> promotes to hour.
    let min_keep_ts = now - REPORT_MINUTE_RETENTION_MS + 5_000;
    let min_drop_ts = now - REPORT_MINUTE_RETENTION_MS - REPORT_MINUTE_BUCKET_MS + 59_000;
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-min-keep", min_keep_ts, min_keep_ts, 50, 60),
            min_keep_ts,
        )
        .unwrap();
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-min-drop", min_drop_ts, min_drop_ts, 70, 80),
            min_drop_ts,
        )
        .unwrap();

    // 3. Hour 90d boundary:
    //    bucket `[now - 90d, now - 90d + 1h)` stays hour.
    //    bucket `[now - 90d - 1h, now - 90d)` ends at `now - 90d` -> promotes to day.
    let hour_keep_ts = now - REPORT_HOUR_RETENTION_MS + 10_000;
    let hour_drop_ts = now - REPORT_HOUR_RETENTION_MS - REPORT_HOUR_BUCKET_MS + 10_000;
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-hour-keep", hour_keep_ts, hour_keep_ts, 90, 100),
            hour_keep_ts,
        )
        .unwrap();
    store
        .record_report_at(
            &make_report(Uuid::new_v4().to_string(), user.id, "dev-hour-drop", hour_drop_ts, hour_drop_ts, 110, 120),
            hour_drop_ts,
        )
        .unwrap();

    let s1 = store.compact_reports_at(now).unwrap();
    assert_eq!(s1.raw_compacted, 5);
    assert!(!s1.has_more);

    // Check raw: only dev-raw-keep remains.
    let remaining_raw = store.list_reports(None, None, 20).unwrap();
    assert_eq!(remaining_raw.len(), 1);
    assert_eq!(remaining_raw[0].device_id, "dev-raw-keep");

    // Check tiers: 2 minute (dev-raw-drop, dev-min-keep), 2 hour (dev-min-drop, dev-hour-keep), 1 day (dev-hour-drop).
    assert_eq!(count_rollups(&store, 1), 2);
    assert_eq!(count_rollups(&store, 2), 2);
    assert_eq!(count_rollups(&store, 3), 1);

    // Re-running compaction at the same `now` is a no-op.
    let s2 = store.compact_reports_at(now).unwrap();
    assert_eq!(s2.raw_compacted, 0);
    assert_eq!(s2.minute_compacted, 0);
    assert_eq!(s2.hour_compacted, 0);
    assert!(!s2.has_more);

    // Advance by 1ms: dev-raw-keep now crosses 24h and moves to minute.
    let s3 = store.compact_reports_at(now + 1).unwrap();
    assert_eq!(s3.raw_compacted, 1);
    assert_eq!(count_raw_reports(&store), 0);
    assert_eq!(count_rollups(&store, 1), 3);

    // Advance to `now + 1m`: dev-min-keep's minute is now completely >= 7d old -> promotes to hour.
    let s4 = store
        .compact_reports_at(now + REPORT_MINUTE_BUCKET_MS)
        .unwrap();
    assert_eq!(s4.minute_compacted, 1);
    assert_eq!(count_rollups(&store, 1), 2);
    assert_eq!(count_rollups(&store, 2), 3);

    // Advance to `now + 1h`: dev-hour-keep's hour is now completely >= 90d old -> promotes to day.
    let s5 = store
        .compact_reports_at(now + REPORT_HOUR_BUCKET_MS)
        .unwrap();
    assert_eq!(s5.hour_compacted, 1);
    assert_eq!(count_rollups(&store, 2), 2);
    assert_eq!(count_rollups(&store, 3), 2);

    // Advance 1000 days: daily rows are retained long term.
    let _ = store
        .compact_reports_at(now + 1000 * REPORT_DAY_BUCKET_MS)
        .unwrap();
    assert_eq!(count_raw_reports(&store), 0);
    assert_eq!(count_rollups(&store, 1), 0);
    assert_eq!(count_rollups(&store, 2), 0);
    assert_eq!(count_rollups(&store, 3), 6);

    // All totals remain intact!
    let summary = store.summarize_reports(None, None).unwrap();
    let total_up: u64 = summary.iter().map(|r| r.total_uploaded_bytes).sum();
    let total_down: u64 = summary.iter().map(|r| r.total_downloaded_bytes).sum();
    let total_cnt: i64 = summary.iter().map(|r| r.report_count).sum();
    assert_eq!(total_up, 10 + 30 + 50 + 70 + 90 + 110);
    assert_eq!(total_down, 20 + 40 + 60 + 80 + 100 + 120);
    assert_eq!(total_cnt, 6);
}

#[test]
fn retry_after_compaction_does_not_double_count_and_dedup_expires() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let alice = store.create_user("alice@example.com", "$argon2id$stub").unwrap();
    let bob = store.create_user("bob@example.com", "$argon2id$stub").unwrap();

    let t0 = BASE_DAY;
    let r1_id = Uuid::new_v4().to_string();
    let r1 = make_report(&r1_id, alice.id, "dev-a", t0, t0 + 10_000, 500, 1500);
    assert_eq!(
        store.record_report_at(&r1, t0 + 10_000).unwrap(),
        ReportInsertOutcome::Inserted
    );

    // Compact at t0 + 2d -> R1 moves to minute rollup + dedup tombstone (expires at t0 + 10s + 7d).
    let t2d = t0 + 2 * REPORT_DAY_BUCKET_MS;
    let c1 = store.compact_reports_at(t2d).unwrap();
    assert_eq!(c1.raw_compacted, 1);
    assert_eq!(count_raw_reports(&store), 0);
    assert_eq!(count_dedup(&store), 1);

    // Retry R1 from same (user, device) -> Duplicate, no double count.
    assert_eq!(
        store.record_report_at(&r1, t2d + 1_000).unwrap(),
        ReportInsertOutcome::Duplicate
    );
    // Retry R1 from another device -> ReportConflict.
    let r1_other_dev = make_report(&r1_id, alice.id, "dev-other", t0, t0 + 10_000, 500, 1500);
    assert!(matches!(
        store.record_report_at(&r1_other_dev, t2d + 2_000),
        Err(StoreError::ReportConflict)
    ));
    // Retry R1 from another user -> ReportConflict.
    let r1_bob = make_report(&r1_id, bob.id, "dev-a", t0, t0 + 10_000, 500, 1500);
    assert!(matches!(
        store.record_report_at(&r1_bob, t2d + 3_000),
        Err(StoreError::ReportConflict)
    ));

    // Late-arriving distinct report R2 falling into the exact same minute bucket as R1.
    let r2 = make_report(
        Uuid::new_v4().to_string(),
        alice.id,
        "dev-a",
        t0 + 10_000,
        t0 + 20_000,
        250,
        750,
    );
    let r2_recv = t2d + 4_000;
    assert_eq!(
        store.record_report_at(&r2, r2_recv).unwrap(),
        ReportInsertOutcome::Inserted
    );

    // While R2 is raw and R1 is in minute rollup, totals reflect both cleanly.
    let sum_mixed = store.summarize_reports(Some("alice@example.com"), None).unwrap();
    assert_eq!(sum_mixed[0].report_count, 2);
    assert_eq!(sum_mixed[0].total_uploaded_bytes, 750);
    assert_eq!(sum_mixed[0].total_downloaded_bytes, 2250);
    assert_eq!(sum_mixed[0].first_started_at_ms, t0);
    assert_eq!(sum_mixed[0].last_ended_at_ms, t0 + 20_000);

    // After R2's 24h raw window, R2 merges into R1's existing minute bucket.
    let t3d = r2_recv + REPORT_RAW_RETENTION_MS + 1;
    store.compact_reports_at(t3d).unwrap();
    assert_eq!(count_raw_reports(&store), 0);
    assert_eq!(count_rollups(&store, 1), 1);
    assert_eq!(count_dedup(&store), 2);

    let sum_merged = store.summarize_reports(Some("alice@example.com"), None).unwrap();
    assert_eq!(sum_merged[0].report_count, 2);
    assert_eq!(sum_merged[0].total_uploaded_bytes, 750);
    assert_eq!(sum_merged[0].total_downloaded_bytes, 2250);

    // At t0 + 10s + 7d, R1's dedup tombstone expires and is pruned; R2's remains.
    let c_exp1 = store
        .compact_reports_at(t0 + 10_000 + REPORT_DEDUP_RETENTION_MS)
        .unwrap();
    assert_eq!(c_exp1.dedup_pruned, 1);
    assert_eq!(count_dedup(&store), 1);

    // At r2_recv + 7d, R2's dedup tombstone expires and is pruned.
    let c_exp2 = store
        .compact_reports_at(r2_recv + REPORT_DEDUP_RETENTION_MS)
        .unwrap();
    assert_eq!(c_exp2.dedup_pruned, 1);
    assert_eq!(count_dedup(&store), 0);
}

#[test]
fn incremental_bounded_compaction_keeps_invariants_at_every_step() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("inc@example.com", "$argon2id$stub").unwrap();
    let t0 = BASE_DAY;

    let mut expected_up = 0u64;
    let mut expected_down = 0u64;
    for i in 0..25i64 {
        let up = (i as u64 + 1) * 17;
        let down = (i as u64 + 1) * 31;
        expected_up += up;
        expected_down += down;
        let ts = t0 + i * 10_000;
        store
            .record_report_at(
                &make_report(Uuid::new_v4().to_string(), user.id, "dev-1", ts, ts + 5_000, up, down),
                ts + 5_000,
            )
            .unwrap();
    }

    let now = t0 + 2 * REPORT_DAY_BUCKET_MS;
    let mut iterations = 0;
    loop {
        let s = store.compact_reports_bounded(now, 3, 10).unwrap();
        assert!(s.raw_compacted <= 10);
        iterations += 1;

        let summary = store.summarize_reports(None, None).unwrap();
        assert_eq!(summary[0].report_count, 25);
        assert_eq!(summary[0].total_uploaded_bytes, expected_up);
        assert_eq!(summary[0].total_downloaded_bytes, expected_down);

        if !s.has_more {
            break;
        }
        assert!(iterations < 10, "compaction did not terminate");
    }
    assert_eq!(iterations, 3); // 10 + 10 + 5
    assert_eq!(count_raw_reports(&store), 0);

    // Exact multiple check: 10 rows with max_rows_per_tier = 10 -> has_more must be false.
    let dir2 = TempDir::new().unwrap();
    let store2 = Store::open_in_dir(dir2.path()).unwrap();
    let u2 = store2.create_user("exact@example.com", "$argon2id$stub").unwrap();
    for i in 0..10i64 {
        store2
            .record_report_at(
                &make_report(Uuid::new_v4().to_string(), u2.id, "dev-1", t0 + i, t0 + i, 1, 2),
                t0 + i,
            )
            .unwrap();
    }
    let s_exact = store2.compact_reports_bounded(now, 4, 10).unwrap();
    assert_eq!(s_exact.raw_compacted, 10);
    assert!(!s_exact.has_more);
}

#[test]
fn admin_stats_and_prune_piggyback_preserve_totals_across_all_tiers() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let alice = store.create_user("alice@example.com", "$argon2id$stub").unwrap();
    let bob = store.create_user("bob@example.com", "$argon2id$stub").unwrap();

    let now = BASE_DAY + 12 * REPORT_HOUR_BUCKET_MS;
    let d_100 = BASE_DAY - 100 * REPORT_DAY_BUCKET_MS;
    let d_10 = BASE_DAY - 10 * REPORT_DAY_BUCKET_MS;
    let d_2 = BASE_DAY - 2 * REPORT_DAY_BUCKET_MS;

    let seeds = [
        (alice.id, "dev-a1", d_100 + 1000, d_100 + 2000, 1000, 2000), // day
        (alice.id, "dev-a1", d_10 + 1000, d_10 + 2000, 300, 400),     // hour
        (alice.id, "dev-a2", d_2 + 1000, d_2 + 2000, 50, 60),         // minute
        (bob.id, "dev-b1", d_100 + 5000, d_100 + 6000, 5000, 1000),   // day
        (bob.id, "dev-b1", now - 5_000, now - 1_000, 20, 30),         // raw + active
    ];
    for (uid, dev, s, e, up, down) in seeds {
        store
            .record_report_at(&make_report(Uuid::new_v4().to_string(), uid, dev, s, e, up, down), e)
            .unwrap();
    }

    // Seed 1 expired diagnostic and 1 fresh diagnostic to test piggybacked prune return value.
    store
        .record_diagnostics_at(
            alice.id,
            "dev-a1",
            &[make_diag("old.example.com", 10, 20)],
            now - DIAGNOSTICS_RETENTION_MS - 1,
        )
        .unwrap();
    store
        .record_diagnostics_at(
            alice.id,
            "dev-a1",
            &[make_diag("fresh.example.com", now - 100, now - 50)],
            now - 50,
        )
        .unwrap();

    let all_query = StatsQuery {
        from_ms: None,
        to_ms: None,
        bucket_ms: REPORT_DAY_BUCKET_MS,
        email: None,
        device_id: None,
    };
    let before = store.admin_stats(&all_query, now).unwrap();

    // Wait: admin_stats pruned diagnostics already; insert another expired one to verify
    // prune_expired_diagnostics returns ONLY diagnostic count (1), not compacted report count (4).
    store
        .record_diagnostics_at(
            alice.id,
            "dev-a1",
            &[make_diag("old2.example.com", 10, 20)],
            now - DIAGNOSTICS_RETENTION_MS - 100,
        )
        .unwrap();

    let pruned_diags = store.prune_expired_diagnostics(now).unwrap();
    assert_eq!(pruned_diags, 1);
    assert_eq!(count_raw_reports(&store), 1);
    assert_eq!(count_rollups(&store, 1), 1);
    assert_eq!(count_rollups(&store, 2), 1);
    assert_eq!(count_rollups(&store, 3), 2);

    let after = store.admin_stats(&all_query, now).unwrap();
    assert_eq!(after.uploaded_bytes, before.uploaded_bytes);
    assert_eq!(after.downloaded_bytes, before.downloaded_bytes);
    assert_eq!(after.reports, before.reports);
    assert_eq!(after.active_devices, 1);
    assert_eq!(after.top_users.len(), 2);
    assert_eq!(after.top_users[0].email, "bob@example.com");
    assert_eq!(after.top_users[0].uploaded_bytes, 5020);
    assert_eq!(after.top_users[1].email, "alice@example.com");
    assert_eq!(after.top_users[1].uploaded_bytes, 1350);

    // Series matches exact day-bucket sums before compaction.
    assert_eq!(after.series.len(), before.series.len());
    for (a, b) in after.series.iter().zip(before.series.iter()) {
        assert_eq!(a.at_ms, b.at_ms);
        assert_eq!(a.uploaded_bytes, b.uploaded_bytes);
        assert_eq!(a.downloaded_bytes, b.downloaded_bytes);
    }

    // Half-open [d_10, d_2) excludes d_100 and d_2, includes d_10 (hour rollup).
    let win = store
        .admin_stats(
            &StatsQuery {
                from_ms: Some(d_10),
                to_ms: Some(d_2),
                bucket_ms: REPORT_HOUR_BUCKET_MS,
                email: None,
                device_id: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(win.reports, 1);
    assert_eq!(win.uploaded_bytes, 300);
    assert_eq!(win.downloaded_bytes, 400);

    // Nonexistent email returns zeroed stats cleanly.
    let missing = store
        .admin_stats(
            &StatsQuery {
                from_ms: None,
                to_ms: None,
                bucket_ms: REPORT_DAY_BUCKET_MS,
                email: Some("nobody@example.com".into()),
                device_id: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(missing.reports, 0);
    assert_eq!(missing.uploaded_bytes, 0);
    assert!(missing.series.is_empty());
    assert!(store.summarize_reports(Some("nobody@example.com"), None).unwrap().is_empty());

    // Cascade delete on users removes rollups and dedup rows.
    let conn = raw_conn(&store);
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute("DELETE FROM users WHERE id = ?1", params![alice.id])
        .unwrap();
    assert_eq!(count_rollups(&store, 1), 0);
    assert_eq!(count_rollups(&store, 2), 0);
    assert_eq!(count_rollups(&store, 3), 1); // only bob's
    assert_eq!(count_dedup(&store), 0);
}

#[test]
fn stats_rankings_apply_bounds_and_owners_and_merge_equal_routes() {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let alice = store.create_user("alice@example.com", "$argon2id$stub").unwrap();
    let bob = store.create_user("bob@example.com", "$argon2id$stub").unwrap();
    let now = BASE_DAY;

    type Row<'a> = (i64, &'a str, &'a str, i64, &'a [&'a str], &'a serde_json::Value);
    let planned = serde_json::json!({"routeState": "planned", "group": "G", "node": "N"});
    let confirmed = serde_json::json!({"routeState": "confirmed", "group": "G", "node": "N"});
    // Differs only in fields that do not decide the route.
    let confirmed_443 = serde_json::json!(
        {"routeState": "confirmed", "group": "G", "node": "N", "stage": "dial", "port": 443}
    );
    let legacy = serde_json::Value::Null;
    let rows: [Row<'_>; 7] = [
        (alice.id, "a1", "b.test", now - 1000, &["N", "G"], &confirmed),
        (alice.id, "a1", "a.test", now - 900, &["N", "G"], &confirmed_443),
        (alice.id, "a1", "a.test", now - 800, &["N", "G"], &legacy),
        (alice.id, "a2", "c.test", now - 700, &["N", "G"], &planned),
        (alice.id, "a2", "c.test", now - 600, &[], &legacy),
        (bob.id, "a1", "d.test", now - 500, &["N", "G"], &confirmed),
        (alice.id, "a1", "old.test", now - 50_000, &["N", "G"], &confirmed),
    ];
    for (user, device, domain, ended, route, detail) in rows {
        let mut sample = make_diag(domain, ended - 10, ended);
        sample.route = route.iter().map(|hop| hop.to_string()).collect();
        sample.detail = detail.clone();
        sample.uploaded_bytes = 1;
        sample.downloaded_bytes = 2;
        store
            .record_diagnostics_at(user, device, &[sample], now)
            .unwrap();
    }

    type Ranking = (Vec<(String, i64)>, Vec<(String, bool, i64)>);
    let rank = |from: Option<i64>, to: Option<i64>, email: Option<&str>, device: Option<&str>| {
        let query = StatsQuery {
            from_ms: from,
            to_ms: to,
            bucket_ms: REPORT_DAY_BUCKET_MS,
            email: email.map(str::to_owned),
            device_id: device.map(str::to_owned),
        };
        let stats = store.admin_stats(&query, now).unwrap();
        let ranking: Ranking = (
            stats
                .top_domains
                .into_iter()
                .map(|d| (d.domain, d.count))
                .collect(),
            stats
                .top_routes
                .into_iter()
                .map(|r| (r.route, r.unconfirmed, r.count))
                .collect(),
        );
        ranking
    };
    let domains = |list: &[(&str, i64)]| -> Vec<(String, i64)> {
        list.iter().map(|&(d, n)| (d.to_owned(), n)).collect()
    };
    let routes = |list: &[(&str, bool, i64)]| -> Vec<(String, bool, i64)> {
        list.iter()
            .map(|&(r, u, n)| (r.to_owned(), u, n))
            .collect()
    };

    // `from` is inclusive and `to` exclusive; equal traffic ranks by name.
    let (got_domains, got_routes) = rank(Some(now - 1000), Some(now - 500), None, None);
    assert_eq!(
        got_domains,
        domains(&[("a.test", 2), ("c.test", 2), ("b.test", 1)])
    );
    assert_eq!(
        got_routes,
        routes(&[("N → G", false, 3), ("", false, 1), ("N → G", true, 1)])
    );

    let alice_email = Some("alice@example.com");
    assert_eq!(
        rank(None, None, alice_email, Some("a1")).0,
        domains(&[("a.test", 2), ("b.test", 1), ("old.test", 1)])
    );
    assert_eq!(
        rank(Some(now - 1000), None, alice_email, Some("a1")).0,
        domains(&[("a.test", 2), ("b.test", 1)])
    );
    assert_eq!(
        rank(None, Some(now - 900), alice_email, None).0,
        domains(&[("b.test", 1), ("old.test", 1)])
    );
    // A device id alone spans accounts.
    assert_eq!(
        rank(Some(now - 1000), None, None, Some("a1")).0,
        domains(&[("a.test", 2), ("b.test", 1), ("d.test", 1)])
    );
    assert_eq!(
        rank(None, None, Some("bob@example.com"), None).1,
        routes(&[("N → G", false, 1)])
    );
    assert_eq!(
        rank(Some(now), None, None, None),
        (Vec::new(), Vec::new())
    );
}
