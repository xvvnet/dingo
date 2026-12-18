#[cfg(all(target_os = "windows", test))]
use std::path::Path;
use std::path::PathBuf;

use crate::model::Journal;
use crate::ops::JournalStore;

#[cfg(not(target_os = "windows"))]
use crate::model::MAX_JOURNAL_BYTES;

pub const JOURNAL_FILE_NAME: &str = "journal.json";

#[cfg(target_os = "windows")]
pub const LOCK_FILE_NAME: &str = "recovery.lock";

/// Atomic, durable, bounded file-backed journal store.
///
/// On Windows, the store validates that parent and recovery directories are not
/// reparse points, enforces ownership by `NT AUTHORITY\SYSTEM` or
/// `BUILTIN\Administrators`, applies a protected DACL restricting access to
/// `SYSTEM` and `Administrators`, writes temp files with `CREATE_NEW` and
/// `FlushFileBuffers`, and swaps them into place with
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
///
/// On non-Windows hosts (used for unit tests), the store uses atomic temp-file
/// + `sync_all` + `rename` with symlink checks and bounded reads.
pub struct FileJournalStore {
    #[cfg(target_os = "windows")]
    base_dir: PathBuf, // e.g. C:\ProgramData\Dingo
    dir: PathBuf,      // e.g. C:\ProgramData\Dingo\recovery
}

impl FileJournalStore {
    #[cfg(target_os = "windows")]
    pub fn open_system_default() -> Result<Self, String> {
        let program_data = crate::win::program_data_dir()?;
        let base_dir = program_data.join("Dingo");
        let dir = base_dir.join("recovery");
        Ok(Self { base_dir, dir })
    }

    #[cfg(any(test, not(target_os = "windows")))]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        #[cfg(target_os = "windows")]
        let base_dir = dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| dir.clone());
        Self {
            #[cfg(target_os = "windows")]
            base_dir,
            dir,
        }
    }

    pub fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE_NAME)
    }

    #[cfg(target_os = "windows")]
    pub fn acquire_lock(&self) -> Result<RecoveryLock, String> {
        crate::win::ensure_protected_dir(&self.base_dir, false)?;
        crate::win::ensure_protected_dir(&self.dir, true)?;
        let lock_path = self.dir.join(LOCK_FILE_NAME);
        let handle = crate::win::acquire_exclusive_lock_file(&lock_path)?;
        Ok(RecoveryLock { handle })
    }
}

#[cfg(target_os = "windows")]
pub struct RecoveryLock {
    handle: crate::win::OwnedHandle,
}

#[cfg(target_os = "windows")]
impl Drop for RecoveryLock {
    fn drop(&mut self) {
        let _ = &self.handle;
    }
}

impl JournalStore for FileJournalStore {
    fn load(&self) -> Result<Option<Journal>, String> {
        let path = self.journal_path();
        #[cfg(target_os = "windows")]
        {
            if !crate::win::verify_existing_protected_dir(&self.base_dir)? {
                return Ok(None);
            }
            if !crate::win::verify_existing_protected_dir(&self.dir)? {
                return Ok(None);
            }
            let Some(bytes) = crate::win::read_protected_file(&path)? else {
                return Ok(None);
            };
            parse_and_validate(&bytes).map(Some)
        }
        #[cfg(not(target_os = "windows"))]
        {
            portable::load(&self.dir, &path)
        }
    }

    fn save(&self, journal: &Journal) -> Result<(), String> {
        journal.validate()?;
        let bytes = serde_json::to_vec_pretty(journal)
            .map_err(|e| format!("serialize recovery journal: {e}"))?;
        let path = self.journal_path();
        #[cfg(target_os = "windows")]
        {
            crate::win::ensure_protected_dir(&self.base_dir, false)?;
            crate::win::ensure_protected_dir(&self.dir, true)?;
            crate::win::write_protected_file_atomic(&self.dir, &path, &bytes)
        }
        #[cfg(not(target_os = "windows"))]
        {
            portable::save(&self.dir, &path, &bytes)
        }
    }

    fn remove(&self) -> Result<(), String> {
        let path = self.journal_path();
        #[cfg(target_os = "windows")]
        {
            if !crate::win::verify_existing_protected_dir(&self.base_dir)? {
                return Ok(());
            }
            if !crate::win::verify_existing_protected_dir(&self.dir)? {
                return Ok(());
            }
            crate::win::remove_protected_file(&path)
        }
        #[cfg(not(target_os = "windows"))]
        {
            portable::remove(&self.dir, &path)
        }
    }
}

pub(crate) fn parse_and_validate(bytes: &[u8]) -> Result<Journal, String> {
    let journal: Journal =
        serde_json::from_slice(bytes).map_err(|e| format!("parse recovery journal: {e}"))?;
    journal.validate()?;
    Ok(journal)
}

#[cfg(not(target_os = "windows"))]
mod portable {
    use std::fs::{self, OpenOptions};
    use std::io::{ErrorKind, Read, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{Journal, MAX_JOURNAL_BYTES, parse_and_validate};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn reject_symlink(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing to follow symlink: {}", path.display()));
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("stat {}: {e}", path.display())),
        }
    }

    pub fn load(dir: &Path, path: &Path) -> Result<Option<Journal>, String> {
        reject_symlink(dir)?;
        reject_symlink(path)?;
        let mut file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open {}: {e}", path.display())),
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("journal path is not a regular file: {}", path.display()));
        }
        if meta.len() > MAX_JOURNAL_BYTES {
            return Err(format!(
                "journal exceeds maximum size ({} > {} bytes)",
                meta.len(),
                MAX_JOURNAL_BYTES
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        parse_and_validate(&bytes).map(Some)
    }

    pub fn save(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
        reject_symlink(dir)?;
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        reject_symlink(path)?;

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("journal.tmp.{}.{}", std::process::id(), seq));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create temp journal {}: {e}", tmp.display()))?;

        let write_res = (|| -> Result<(), String> {
            file.write_all(bytes)
                .map_err(|e| format!("write temp journal: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("sync temp journal: {e}"))?;
            Ok(())
        })();
        drop(file);

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("rename temp journal: {e}"));
        }

        if let Ok(dir_handle) = fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    }

    pub fn remove(dir: &Path, path: &Path) -> Result<(), String> {
        reject_symlink(dir)?;
        reject_symlink(path)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {}: {e}", path.display())),
        }
    }
}
