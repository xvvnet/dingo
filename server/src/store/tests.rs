//! Lock isolation between admin history reads and everything devices wait on.

use std::sync::mpsc;
use std::thread;

use tempfile::TempDir;

use super::*;
use crate::realtime::{RealtimeConfig, RealtimeHub};

const LIMIT: Duration = Duration::from_secs(5);

/// Run `f` on its own thread; the receiver yields its result once it finishes.
fn spawn<T: Send + 'static>(
    store: &Store,
    f: impl FnOnce(Store) -> T + Send + 'static,
) -> mpsc::Receiver<T> {
    let (tx, rx) = mpsc::channel();
    let store = store.clone();
    thread::spawn(move || tx.send(f(store)));
    rx
}

fn sample(ended_at_ms: i64) -> DiagnosticConnectionInput {
    DiagnosticConnectionInput {
        sample_id: Uuid::new_v4().to_string(),
        started_at_ms: ended_at_ms,
        ended_at_ms,
        domain: "a.example.com".into(),
        uploaded_bytes: 1,
        downloaded_bytes: 1,
        route: vec!["node-1".into()],
        ..Default::default()
    }
}

fn page() -> ConnectionsQuery {
    ConnectionsQuery {
        limit: 50,
        ..Default::default()
    }
}

fn stats() -> StatsQuery {
    StatsQuery {
        from_ms: None,
        to_ms: None,
        bucket_ms: 60_000,
        email: None,
        device_id: None,
    }
}

fn seeded() -> (TempDir, Store, i64, i64) {
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("a@example.com", "$stub").unwrap().id;
    let session = store
        .create_device_session(user, "dev-1", "hash-1")
        .unwrap();
    store
        .record_diagnostics(user, "dev-1", &[sample(now_ms())])
        .unwrap();
    (dir, store, user, session)
}

#[test]
fn devices_and_live_never_wait_for_an_admin_history_read() {
    let (_dir, store, user, session) = seeded();

    // Stand in for a slow admin read: the read connection is busy inside an open snapshot.
    let mut reader = store.lock_reader().unwrap();
    let snapshot = reader.transaction().unwrap();
    let count = |conn: &Connection| -> i64 {
        conn.query_row("SELECT COUNT(*) FROM diagnostic_connections", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    assert_eq!(count(&snapshot), 1);

    let page_rx = spawn(&store, |s| s.list_admin_connections(&page(), now_ms()));
    let stats_rx = spawn(&store, |s| s.admin_stats(&stats(), now_ms()));
    let logs_rx = spawn(&store, |s| {
        s.list_runtime_logs(
            &RuntimeLogQuery {
                limit: 50,
                ..Default::default()
            },
            now_ms(),
        )
    });
    // They queue for the one read connection, without holding the write connection meanwhile.
    thread::sleep(Duration::from_millis(100));

    let device = spawn(&store, move |s| {
        assert!(s.authenticate_token_hash("hash-1").unwrap().is_some());
        assert_eq!(s.poll_session(session, "hash-1").unwrap(), Some(0));
        let stored = s
            .record_diagnostics(user, "dev-1", &[sample(now_ms())])
            .unwrap();
        assert_eq!(stored.accepted, 1);
        let live = RealtimeHub::new(RealtimeConfig::default())
            .build_live_snapshot(&s)
            .unwrap();
        assert_eq!(live.len(), 1);
        s.recorded_connections(&[("a@example.com", "dev-1", Uuid::new_v4().to_string())])
            .unwrap();
    });
    device
        .recv_timeout(LIMIT)
        .expect("device work waited for an admin read");

    assert!(page_rx.try_recv().is_err());
    assert!(stats_rx.try_recv().is_err());
    assert!(logs_rx.try_recv().is_err());
    // The concurrent upload stays outside the open snapshot.
    assert_eq!(count(&snapshot), 1);
    drop(snapshot);
    drop(reader);

    let page = page_rx.recv_timeout(LIMIT).unwrap().unwrap();
    assert_eq!((page.total, page.connections.len()), (2, 2));
    stats_rx.recv_timeout(LIMIT).unwrap().unwrap();
    logs_rx.recv_timeout(LIMIT).unwrap().unwrap();

    // No read transaction outlives its call, or this checkpoint would report busy.
    let busy: i64 = store
        .lock_conn()
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    assert_eq!(busy, 0);
}

#[test]
fn admin_reads_still_drop_expired_history_and_cannot_write() {
    let (_dir, store, user, _) = seeded();
    let now = now_ms();
    let expire = || {
        store
            .record_diagnostics_at(
                user,
                "dev-1",
                &[sample(now)],
                now - DIAGNOSTICS_RETENTION_MS - 1,
            )
            .unwrap();
    };

    expire();
    assert_eq!(store.list_admin_connections(&page(), now).unwrap().total, 1);
    expire();
    assert_eq!(
        store.admin_stats(&stats(), now).unwrap().top_domains[0].count,
        1
    );
    assert_eq!(store.prune_expired_diagnostics(now).unwrap(), 0);

    assert!(store
        .lock_reader()
        .unwrap()
        .execute("DELETE FROM diagnostic_connections", [])
        .is_err());
}

#[test]
fn poll_session_checks_access_and_rarely_writes_last_seen() {
    let (_dir, store, user, session) = seeded();
    let set_seen = |at: i64| {
        store
            .lock_conn()
            .unwrap()
            .execute("UPDATE sessions SET last_seen_at_ms = ?1", [at])
            .unwrap();
    };
    let seen = || store.list_devices(None, true).unwrap()[0].last_seen_at_ms;

    let recent = now_ms() - 30_000;
    set_seen(recent);
    store.poll_session(session, "hash-1").unwrap();
    store.authenticate_token_hash("hash-1").unwrap();
    assert_eq!(seen(), recent);

    let stale = now_ms() - 61_000;
    set_seen(stale);
    store.poll_session(session, "hash-1").unwrap();
    assert!(seen() > stale);
    set_seen(stale);
    store.authenticate_token_hash("hash-1").unwrap();
    assert!(seen() > stale);

    // Another session's token never passes, and a refused check records nothing.
    let other = store
        .create_device_session(user, "dev-2", "hash-2")
        .unwrap();
    assert_eq!(store.poll_session(session, "hash-2").unwrap(), None);
    assert_eq!(store.poll_session(other, "hash-2").unwrap(), Some(0));
    store.revoke_session_by_id(session).unwrap();
    set_seen(stale);
    assert_eq!(store.poll_session(session, "hash-1").unwrap(), None);
    assert!(store
        .list_devices(None, true)
        .unwrap()
        .iter()
        .all(|d| d.last_seen_at_ms == stale));
    store
        .update_user_admin("a@example.com", Some(true), None)
        .unwrap();
    assert_eq!(store.poll_session(other, "hash-2").unwrap(), None);
}
