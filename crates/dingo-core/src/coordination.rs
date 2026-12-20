//! Cross-process atomic App Group coordination between the iOS App (`net.xvv.dingo.ios`) and
//! the iOS Packet Tunnel Extension (`net.xvv.dingo.ios.tunnel`).
//!
//! Guarantees:
//! 1. **Zero WebSocket Competition (`WsLease`)**:
//!    - While the Tunnel Extension holds a fresh lease in `runtime/ws-lease.json`, the App yields
//!      `/v1/events` WebSocket ownership so both processes never open competing WebSockets.
//!    - Stale leases (e.g. if iOS jetsammed the extension without calling `stopTunnel`) expire
//!      automatically after `WS_LEASE_TTL_MS`.
//! 2. **Reliable Logout / Switch / Revocation Propagation (`SessionEpoch`)**:
//!    - Every login, logout, revocation, or server switch atomically updates `runtime/session-epoch.json`.
//!    - The Tunnel Extension watches this epoch file and terminates the tunnel immediately if the
//!      user logged out or switched servers in the App (even if NE stop IPC races or fails).
//!    - Conversely, when the Extension receives `session.revoked` or HTTP 401 while the App is
//!      suspended, it records `revoked: true` in the epoch file so the App reflects revocation
//!      cleanly on foreground resume.
//!
//! Contains strictly non-secret metadata only — never bearer tokens, passwords, or YAML configs.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::storage::{atomic_write_private, read_bounded_regular_file, remove_file_if_exists};

/// Default TTL after which an un-refreshed extension WebSocket lease is treated as stale (20s).
pub const WS_LEASE_TTL_MS: u64 = 20_000;
/// Recommended heartbeat cadence for the extension to refresh its WebSocket lease (5s).
pub const WS_LEASE_HEARTBEAT_MS: u64 = 5_000;
const MAX_COORDINATION_FILE_BYTES: u64 = 8 * 1024;
const COORDINATION_VERSION: u32 = 1;

fn default_version() -> u32 {
    COORDINATION_VERSION
}

/// Active WebSocket ownership lease written by the Packet Tunnel Extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsLease {
    #[serde(default = "default_version")]
    pub version: u32,
    pub owner: String,
    pub session_id: String,
    pub scope_fingerprint: String,
    pub updated_at_ms: u64,
    pub pid: u32,
}

impl WsLease {
    pub fn is_active_at(&self, now_ms: u64, ttl_ms: u64) -> bool {
        self.owner == "extension"
            && !self.session_id.trim().is_empty()
            && self.updated_at_ms > 0
            && now_ms.saturating_sub(self.updated_at_ms) <= ttl_ms
    }
}

/// Shared cross-process authentication session epoch stored in `runtime/session-epoch.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEpoch {
    #[serde(default = "default_version")]
    pub version: u32,
    pub epoch: u64,
    pub scope_fingerprint: String,
    pub account: Option<String>,
    pub signed_in: bool,
    #[serde(default)]
    pub revoked: bool,
    pub updated_at_ms: u64,
}

/// Exclusive cross-process guard over `runtime/session-epoch.lock`.
///
/// Hold this guard only across fast local metadata, state-file, and Keychain updates — never
/// across network requests, IPC, or host/provider callbacks.
pub struct SessionEpochLock<'a> {
    store: &'a SharedCoordinationStore,
    _lock: std::fs::File,
}

impl SessionEpochLock<'_> {
    pub fn read(&self) -> Option<SessionEpoch> {
        self.store.read_session_epoch()
    }

    pub fn current_epoch(&self) -> u64 {
        self.read().map_or(0, |ep| ep.epoch)
    }

    pub fn publish(
        &mut self,
        scope_fingerprint: &str,
        account: Option<&str>,
        signed_in: bool,
        revoked: bool,
        now_ms: u64,
    ) -> Result<SessionEpoch, String> {
        self.store.publish_session_epoch_locked(
            scope_fingerprint,
            account,
            signed_in,
            revoked,
            now_ms,
        )
    }
}

/// File-backed atomic coordinator rooted at `<data_dir>/runtime/`.
#[derive(Debug, Clone)]
pub struct SharedCoordinationStore {
    ws_lease_path: PathBuf,
    session_epoch_path: PathBuf,
}

impl SharedCoordinationStore {
    pub fn new(base_data_dir: &Path) -> Self {
        let runtime_dir = base_data_dir.join("runtime");
        Self {
            ws_lease_path: runtime_dir.join("ws-lease.json"),
            session_epoch_path: runtime_dir.join("session-epoch.json"),
        }
    }

    pub fn ws_lease_path(&self) -> &Path {
        &self.ws_lease_path
    }

    pub fn session_epoch_path(&self) -> &Path {
        &self.session_epoch_path
    }

    fn lock_record(path: &Path) -> Result<std::fs::File, String> {
        // A rename replaces the data inode. Serialize the entire read/modify/write on a stable sibling.
        let lock_path = path.with_extension("lock");
        crate::storage::ensure_private_dir(lock_path.parent().expect("runtime directory"))?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lock = options
            .open(lock_path)
            .map_err(|e| format!("Open coordination lock: {e}"))?;
        lock.lock()
            .map_err(|e| format!("Lock coordination file: {e}"))?;
        Ok(lock)
    }

    /// Only a newly started tunnel may take ownership from another session.
    pub fn upsert_extension_ws_lease(
        &self,
        session_id: &str,
        scope_fingerprint: &str,
        now_ms: u64,
    ) -> Result<WsLease, String> {
        let _lock = Self::lock_record(&self.ws_lease_path)?;
        let lease = WsLease {
            version: COORDINATION_VERSION,
            owner: "extension".to_owned(),
            session_id: session_id.to_owned(),
            scope_fingerprint: scope_fingerprint.to_owned(),
            updated_at_ms: now_ms,
            pid: std::process::id(),
        };
        self.write_ws_lease(&lease)?;
        Ok(lease)
    }

    /// A delayed heartbeat cannot recreate a released lease or replace its successor.
    pub fn refresh_extension_ws_lease(
        &self,
        session_id: &str,
        now_ms: u64,
    ) -> Result<bool, String> {
        let _lock = Self::lock_record(&self.ws_lease_path)?;
        let Some(mut lease) = self.load_ws_lease()? else {
            return Ok(false);
        };
        if lease.session_id != session_id {
            return Ok(false);
        }
        lease.updated_at_ms = now_ms;
        self.write_ws_lease(&lease)?;
        Ok(true)
    }

    fn write_ws_lease(&self, lease: &WsLease) -> Result<(), String> {
        let bytes =
            serde_json::to_vec(lease).map_err(|e| format!("Failed to serialize WS lease: {e}"))?;
        atomic_write_private(&self.ws_lease_path, &bytes)
    }

    /// Read the current WS lease, if present and valid.
    pub fn read_ws_lease(&self) -> Option<WsLease> {
        self.load_ws_lease().ok().flatten()
    }

    fn load_ws_lease(&self) -> Result<Option<WsLease>, String> {
        let Some(bytes) =
            read_bounded_regular_file(&self.ws_lease_path, MAX_COORDINATION_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let lease: WsLease =
            serde_json::from_slice(&bytes).map_err(|e| format!("Invalid WS lease: {e}"))?;
        Ok((lease.version == COORDINATION_VERSION).then_some(lease))
    }

    /// Return `true` if a Packet Tunnel Extension currently owns the active WebSocket lease
    /// (not expired past `ttl_ms`).
    pub fn is_extension_ws_active(&self, now_ms: u64, ttl_ms: u64) -> bool {
        self.read_ws_lease()
            .is_some_and(|lease| lease.is_active_at(now_ms, ttl_ms))
    }

    /// Release the extension WS lease ONLY if it still belongs to `session_id` (prevents a slow
    /// shutting-down extension instance from clobbering a newer extension session's lease).
    pub fn release_extension_ws_lease(&self, session_id: &str) -> Result<(), String> {
        let _lock = Self::lock_record(&self.ws_lease_path)?;
        if self
            .load_ws_lease()?
            .is_none_or(|current| current.session_id != session_id)
        {
            return Ok(());
        }
        remove_file_if_exists(&self.ws_lease_path)
    }

    /// Read the shared session epoch, if present and valid.
    pub fn read_session_epoch(&self) -> Option<SessionEpoch> {
        let bytes =
            read_bounded_regular_file(&self.session_epoch_path, MAX_COORDINATION_FILE_BYTES)
                .ok()??;
        let parsed: SessionEpoch = serde_json::from_slice(&bytes).ok()?;
        (parsed.version == COORDINATION_VERSION).then_some(parsed)
    }

    /// Acquire the cross-process lock serializing `SessionEpoch` checks, credential/state commits,
    /// and epoch publication.
    pub fn lock_session_epoch(&self) -> Result<SessionEpochLock<'_>, String> {
        let lock = Self::lock_record(&self.session_epoch_path)?;
        Ok(SessionEpochLock {
            store: self,
            _lock: lock,
        })
    }

    /// Atomically increment the shared session epoch and record the latest session state.
    pub fn publish_session_epoch(
        &self,
        scope_fingerprint: &str,
        account: Option<&str>,
        signed_in: bool,
        revoked: bool,
        now_ms: u64,
    ) -> Result<SessionEpoch, String> {
        let mut lock = self.lock_session_epoch()?;
        lock.publish(scope_fingerprint, account, signed_in, revoked, now_ms)
    }

    fn publish_session_epoch_locked(
        &self,
        scope_fingerprint: &str,
        account: Option<&str>,
        signed_in: bool,
        revoked: bool,
        now_ms: u64,
    ) -> Result<SessionEpoch, String> {
        let next_epoch = self
            .read_session_epoch()
            .map_or(0, |prev| prev.epoch)
            .checked_add(1)
            .ok_or("Session epoch exhausted")?;
        let next = SessionEpoch {
            version: COORDINATION_VERSION,
            epoch: next_epoch,
            scope_fingerprint: scope_fingerprint.to_owned(),
            account: if signed_in {
                account.map(str::to_owned)
            } else {
                None
            },
            signed_in,
            revoked,
            updated_at_ms: now_ms,
        };
        let bytes = serde_json::to_vec(&next)
            .map_err(|e| format!("Failed to serialize session epoch: {e}"))?;
        atomic_write_private(&self.session_epoch_path, &bytes)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use uuid::Uuid;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("dingo-coord-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ws_lease_acquire_refresh_ttl_and_session_guarded_release() {
        let dir = TempDir::new("ws-lease");
        let store = SharedCoordinationStore::new(&dir.0);

        assert!(!store.is_extension_ws_active(1_000, WS_LEASE_TTL_MS));

        store
            .upsert_extension_ws_lease("sess-1", "scope-a", 10_000)
            .unwrap();
        assert!(store.is_extension_ws_active(10_000, WS_LEASE_TTL_MS));
        assert!(store.is_extension_ws_active(29_999, WS_LEASE_TTL_MS));
        assert!(!store.is_extension_ws_active(30_001, WS_LEASE_TTL_MS));

        // Newer session replaces lease; old session's late release must NOT delete new lease.
        store
            .upsert_extension_ws_lease("sess-2", "scope-a", 35_000)
            .unwrap();
        assert!(!store.refresh_extension_ws_lease("sess-1", 36_000).unwrap());
        store.release_extension_ws_lease("sess-1").unwrap();
        assert_eq!(store.read_ws_lease().unwrap().session_id, "sess-2");
        assert!(store.refresh_extension_ws_lease("sess-2", 38_000).unwrap());
        assert_eq!(store.read_ws_lease().unwrap().updated_at_ms, 38_000);
        assert!(store.is_extension_ws_active(40_000, WS_LEASE_TTL_MS));

        // Matching session release clears lease cleanly.
        store.release_extension_ws_lease("sess-2").unwrap();
        assert!(!store.refresh_extension_ws_lease("sess-2", 41_000).unwrap());
        assert!(!store.is_extension_ws_active(40_000, WS_LEASE_TTL_MS));
    }

    #[test]
    fn independent_writers_publish_distinct_session_epochs() {
        let dir = TempDir::new("epoch-race");
        let barrier = std::sync::Barrier::new(8);
        let mut epochs = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let store = SharedCoordinationStore::new(&dir.0);
                        barrier.wait();
                        store
                            .publish_session_epoch("scope", None, false, false, 1000)
                            .unwrap()
                            .epoch
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        epochs.sort_unstable();
        assert_eq!(epochs, (1..=8).collect::<Vec<_>>());
        let store = SharedCoordinationStore::new(&dir.0);
        assert_eq!(store.read_session_epoch().unwrap().epoch, 8);
    }

    #[test]
    fn session_epoch_increments_atomically_and_rejects_symlinks() {
        let dir = TempDir::new("epoch");
        let store = SharedCoordinationStore::new(&dir.0);

        assert_eq!(store.read_session_epoch(), None);

        let e1 = store
            .publish_session_epoch("scope-a", Some("alice@test"), true, false, 1000)
            .unwrap();
        assert_eq!(e1.epoch, 1);
        assert!(e1.signed_in);
        assert!(!e1.revoked);

        let e2 = store
            .publish_session_epoch("scope-a", None, false, true, 2000)
            .unwrap();
        assert_eq!(e2.epoch, 2);
        assert!(!e2.signed_in);
        assert!(e2.revoked);
        assert_eq!(store.read_session_epoch(), Some(e2));

        #[cfg(unix)]
        {
            fs::remove_file(store.session_epoch_path()).unwrap();
            let decoy = dir.0.join("decoy.json");
            fs::write(&decoy, r#"{"version":1,"epoch":99,"scopeFingerprint":"x","signedIn":true,"revoked":false,"updatedAtMs":1}"#).unwrap();
            std::os::unix::fs::symlink(&decoy, store.session_epoch_path()).unwrap();
            assert_eq!(store.read_session_epoch(), None);
        }
    }

    #[test]
    fn session_epoch_lock_serializes_transactions_and_clears_account_on_sign_out() {
        let dir = TempDir::new("epoch-lock");
        let store = SharedCoordinationStore::new(&dir.0);

        let mut lock = store.lock_session_epoch().unwrap();
        let e1 = lock
            .publish("scope-a", Some("alice@test"), true, false, 1_000)
            .unwrap();
        assert_eq!(e1.epoch, 1);
        assert_eq!(e1.account.as_deref(), Some("alice@test"));

        let acquired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let acquired_c = std::sync::Arc::clone(&acquired);
        let dir_path = dir.0.clone();
        let th = std::thread::spawn(move || {
            let store2 = SharedCoordinationStore::new(&dir_path);
            let mut lock2 = store2.lock_session_epoch().unwrap();
            acquired_c.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(lock2.current_epoch(), 1);
            // Signed-out publication must always clear account even if caller passes Some(...).
            lock2
                .publish("scope-a", Some("alice@test"), false, true, 2_000)
                .unwrap()
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !acquired.load(std::sync::atomic::Ordering::SeqCst),
            "second lock_session_epoch must block while first guard is held"
        );
        drop(lock);

        let e2 = th.join().unwrap();
        assert_eq!(e2.epoch, 2);
        assert!(!e2.signed_in);
        assert!(e2.revoked);
        assert_eq!(e2.account, None);
    }
}
