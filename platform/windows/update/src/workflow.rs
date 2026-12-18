//! Elevated update orchestration and cross-platform path/cleanup helpers.
//!
//! All privileged OS operations (token elevation checks, ACLs, known folders, non-reparse opens,
//! `CreateProcessW`, reboot-delayed cleanup) live behind `UpdateEnv` in `win.rs` so every
//! verification, fallback, link-guard, and cleanup branch is unit-tested on non-Windows hosts.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use nsh_updater::Config;

use crate::feed::{
    HttpFetcher, MAX_ARCHIVE_BYTES, STAGED_ARCHIVE_NAME, download_verified_archive,
    fetch_and_verify_manifest, read_bounded, remove_file_if_exists,
};
use crate::shared_update::{
    VerifiedUpdate, verify_and_extract_installer, verify_archive_hash_and_size,
};

pub const WORK_DIR_PREFIX: &str = "work-";
pub const EXPECTED_INSTALL_DIR_NAME: &str = "dingo";

/// Fixed Inno Setup arguments passed when launching the verified extracted installer.
///
/// No caller-supplied parameters are ever appended.
pub const INNO_SILENT_ARGS: &str =
    "/SP- /SILENT /SUPPRESSMSGBOXES /CLOSEAPPLICATIONS /NORESTART /DINGOUPDATE=1";

const MAX_DELETE_DEPTH: usize = 8;

/// Platform boundary for the elevated update handoff.
pub trait UpdateEnv {
    type Lock;

    /// Ensure `%ProgramData%\Dingo\updates` exists, is not a reparse point, is owned by
    /// `SYSTEM` or `BUILTIN\Administrators`, and has a protected admin-only DACL.
    fn prepare_updates_dir(&self) -> Result<PathBuf, String>;

    /// Acquire an exclusive cross-process lock inside `updates_dir` (e.g. `install.lock`).
    fn acquire_lock(&self, updates_dir: &Path) -> Result<Self::Lock, String>;

    /// Create a fresh, unique, admin-only `work-<uuid>` directory inside `updates_dir`.
    fn create_work_dir(&self, updates_dir: &Path) -> Result<PathBuf, String>;

    /// Open the elevated caller's staged `%LOCALAPPDATA%\Dingo\updates\update.zip` without
    /// following symlinks or reparse points.
    ///
    /// Returns `Ok(None)` when absent, inaccessible (e.g. standard user -> separate admin UAC),
    /// or rejected as a link/reparse point so the workflow falls back to downloading from the
    /// signed feed directly into `work-<uuid>`.
    fn open_staged_archive(&self) -> Result<Option<Box<dyn Read>>, String>;

    /// Confirm `installer_path` sits directly inside `work_dir`, is a regular non-reparse file,
    /// and is owned by `SYSTEM` or `BUILTIN\Administrators`.
    fn verify_extracted_installer(
        &self,
        work_dir: &Path,
        installer_path: &Path,
    ) -> Result<(), String>;

    /// Launch `installer_path` directly with `lpApplicationName` and fixed `INNO_SILENT_ARGS`,
    /// using `work_dir` as working directory, without waiting for it to exit.
    fn launch_installer(&self, work_dir: &Path, installer_path: &Path) -> Result<(), String>;

    /// Best-effort schedule deferred removal (e.g. `MOVEFILE_DELAY_UNTIL_REBOOT`) of the extracted
    /// installer and `work_dir` after the installer has been launched.
    fn schedule_cleanup(&self, work_dir: &Path, installer_path: &Path);
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct InstallOutcome {
    pub version: String,
    pub installer_name: String,
    pub used_staged_archive: bool,
    pub work_dir: PathBuf,
}

struct WorkDirGuard {
    path: Option<PathBuf>,
}

impl WorkDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("WorkDirGuard already disarmed")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for WorkDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = remove_tree_no_follow(&path, 0);
        }
    }
}

/// Execute the authoritative elevated update handoff.
pub fn run_install<E: UpdateEnv>(
    config: &Config,
    fetcher: &dyn HttpFetcher,
    env: &E,
) -> Result<InstallOutcome, String> {
    let updates_dir = env.prepare_updates_dir()?;
    let _lock = env.acquire_lock(&updates_dir)?;

    // Sweep stale `work-*` directories left behind by prior runs (ignoring any still in use).
    sweep_stale_work_dirs(&updates_dir);

    // Authoritative signed manifest verification against the pinned key.
    let update = fetch_and_verify_manifest(config, fetcher)?;

    // Create a fresh admin-only staging directory; automatically removed on any error before launch.
    let work_dir_path = env.create_work_dir(&updates_dir)?;
    let mut guard = WorkDirGuard::new(work_dir_path.clone());
    let work_dir = guard.path().to_path_buf();

    // Try copying the caller's staged archive into our protected dir and verify its SHA-256 there.
    // Never execute from or trust %LOCALAPPDATA% directly. If unavailable (e.g. separate admin
    // account on over-the-shoulder UAC) or mismatched, download fresh from the signed feed.
    let (work_zip, used_staged_archive) = match try_copy_and_verify_staged(env, &work_dir, &update)
    {
        Some(path) => (path, true),
        None => {
            let downloaded = download_verified_archive(fetcher, &update, &work_dir)?;
            verify_archive_hash_and_size(&downloaded, &update.sha256, update.size)?;
            (downloaded, false)
        }
    };

    // Extract strictly the single expected installer executable into the admin-only work dir.
    let installer_path =
        verify_and_extract_installer(&work_zip, &update.installer_name, &work_dir)?;

    // Remove the archive copy immediately to avoid leaving up to 256 MiB of privileged debris.
    let _ = fs::remove_file(&work_zip);

    env.verify_extracted_installer(&work_dir, &installer_path)?;
    env.launch_installer(&work_dir, &installer_path)?;

    // Inno Setup is now running; keep work_dir intact until it finishes or the next reboot/run.
    guard.disarm();
    env.schedule_cleanup(&work_dir, &installer_path);

    Ok(InstallOutcome {
        version: update.version,
        installer_name: update.installer_name,
        used_staged_archive,
        work_dir: work_dir_path,
    })
}

fn try_copy_and_verify_staged<E: UpdateEnv>(
    env: &E,
    work_dir: &Path,
    update: &VerifiedUpdate,
) -> Option<PathBuf> {
    let mut reader = match env.open_staged_archive() {
        Ok(Some(r)) => r,
        Ok(None) | Err(_) => return None,
    };

    let work_zip = work_dir.join(STAGED_ARCHIVE_NAME);
    if remove_file_if_exists(&work_zip).is_err() {
        return None;
    }

    let max_bytes = update
        .size
        .map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
    if max_bytes == 0 {
        return None;
    }

    let copy_ok = (|| -> Result<(), String> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&work_zip)
            .map_err(|e| format!("create work archive failed: {e}"))?;
        let written = read_bounded(reader.as_mut(), max_bytes, |chunk| {
            out.write_all(chunk)
                .map_err(|e| format!("write work archive failed: {e}"))
        })?;
        if written == 0 {
            return Err("staged archive is empty".to_owned());
        }
        out.flush()
            .map_err(|e| format!("flush work archive failed: {e}"))?;
        out.sync_all()
            .map_err(|e| format!("sync work archive failed: {e}"))?;
        Ok(())
    })();

    drop(reader);
    if copy_ok.is_err() {
        let _ = fs::remove_file(&work_zip);
        return None;
    }

    if verify_archive_hash_and_size(&work_zip, &update.sha256, update.size).is_err() {
        let _ = fs::remove_file(&work_zip);
        return None;
    }

    Some(work_zip)
}

/// Best-effort removal of stale `work-*` entries inside `updates_dir` without following symlinks
/// or reparse points.
pub fn sweep_stale_work_dirs(updates_dir: &Path) {
    let Ok(entries) = fs::read_dir(updates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(WORK_DIR_PREFIX) {
            continue;
        }
        let _ = remove_tree_no_follow(&entry.path(), 0);
    }
}

/// Recursively remove `path` without ever descending into symlinks or Windows reparse points.
pub fn remove_tree_no_follow(path: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_DELETE_DEPTH {
        return Err(io::Error::other("directory recursion depth exceeded"));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let is_link = is_symlink_or_reparse(&meta);
    if is_link {
        if meta.is_dir() {
            return fs::remove_dir(path);
        }
        return fs::remove_file(path);
    }
    if !meta.is_dir() {
        return fs::remove_file(path);
    }
    let mut first_err: Option<io::Error> = None;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Err(err) = remove_tree_no_follow(&entry.path(), depth + 1)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
    }
    match fs::remove_dir(path) {
        Ok(()) => match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        },
        Err(err) => Err(first_err.unwrap_or(err)),
    }
}

#[cfg(target_os = "windows")]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(target_os = "windows"))]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Strip `\\?\` from a canonicalized Windows local-drive path (`\\?\C:\...`).
/// Rejects UNC (`\\?\UNC\...`) and device paths so the updater never runs from a network share.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn strip_win_drive_verbatim(raw: &str) -> Result<String, String> {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        Ok(stripped.to_owned())
    } else {
        Err("Path must be a local drive path.".to_owned())
    }
}

/// Returns true iff `install_dir` is `<program_files>\Dingo` (case-insensitive segment match).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn is_expected_install_dir(program_files: &str, install_dir: &str) -> bool {
    let pf_parts: Vec<String> = program_files
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let dir_parts: Vec<String> = install_dir
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    dir_parts.len() == pf_parts.len() + 1
        && pf_parts.iter().zip(dir_parts.iter()).all(|(a, b)| a == b)
        && dir_parts[pf_parts.len()] == EXPECTED_INSTALL_DIR_NAME
}

/// Build the exact Windows command line for `CreateProcessW`: `"<installer_path>" <fixed args>`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn build_inno_command_line(installer_path: &Path) -> Result<String, String> {
    let raw = installer_path
        .to_str()
        .ok_or_else(|| "Installer path is not valid UTF-8.".to_owned())?;
    if raw.is_empty()
        || raw.contains('"')
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
    {
        return Err("Installer path contains invalid characters.".to_owned());
    }
    Ok(format!("\"{raw}\" {INNO_SILENT_ARGS}"))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Cursor, Write};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use uuid::Uuid;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::feed::parse_and_validate_config;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("dingo-upd-helper-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = remove_tree_no_follow(&self.0, 0);
        }
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        buf.into_inner()
    }

    struct MockFetcher {
        files: HashMap<String, Vec<u8>>,
        downloads: AtomicUsize,
    }

    impl MockFetcher {
        fn new() -> Self {
            Self {
                files: HashMap::new(),
                downloads: AtomicUsize::new(0),
            }
        }

        fn insert(&mut self, url: &str, bytes: Vec<u8>) {
            self.files.insert(url.to_owned(), bytes);
        }
    }

    impl HttpFetcher for MockFetcher {
        fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
            let data = self
                .files
                .get(url)
                .ok_or_else(|| format!("404 for {url}"))?;
            if data.len() as u64 > max_bytes {
                return Err("too large".to_owned());
            }
            Ok(data.clone())
        }

        fn download_to_writer(
            &self,
            url: &str,
            max_bytes: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
        ) -> Result<u64, String> {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            let data = self
                .files
                .get(url)
                .ok_or_else(|| format!("404 for {url}"))?;
            if data.len() as u64 > max_bytes {
                return Err("too large".to_owned());
            }
            sink(data)?;
            Ok(data.len() as u64)
        }
    }

    struct MockEnv {
        updates_dir: PathBuf,
        staged_bytes: Mutex<Option<Result<Vec<u8>, String>>>,
        launched: Mutex<Vec<(PathBuf, PathBuf)>>,
        scheduled: Mutex<Vec<(PathBuf, PathBuf)>>,
        fail_launch: bool,
        fail_lock: bool,
    }

    impl MockEnv {
        fn new(updates_dir: PathBuf) -> Self {
            Self {
                updates_dir,
                staged_bytes: Mutex::new(None),
                launched: Mutex::new(Vec::new()),
                scheduled: Mutex::new(Vec::new()),
                fail_launch: false,
                fail_lock: false,
            }
        }
    }

    impl UpdateEnv for MockEnv {
        type Lock = ();

        fn prepare_updates_dir(&self) -> Result<PathBuf, String> {
            fs::create_dir_all(&self.updates_dir).map_err(|e| e.to_string())?;
            Ok(self.updates_dir.clone())
        }

        fn acquire_lock(&self, _updates_dir: &Path) -> Result<Self::Lock, String> {
            if self.fail_lock {
                return Err("Another update installation is already in progress.".to_owned());
            }
            Ok(())
        }

        fn create_work_dir(&self, updates_dir: &Path) -> Result<PathBuf, String> {
            let dir = updates_dir.join(format!("{WORK_DIR_PREFIX}{}", Uuid::new_v4()));
            fs::create_dir(&dir).map_err(|e| e.to_string())?;
            Ok(dir)
        }

        fn open_staged_archive(&self) -> Result<Option<Box<dyn Read>>, String> {
            match self.staged_bytes.lock().unwrap().clone() {
                None => Ok(None),
                Some(Ok(bytes)) => Ok(Some(Box::new(Cursor::new(bytes)))),
                Some(Err(e)) => Err(e),
            }
        }

        fn verify_extracted_installer(
            &self,
            work_dir: &Path,
            installer_path: &Path,
        ) -> Result<(), String> {
            if installer_path.parent() != Some(work_dir) {
                return Err("installer outside work dir".to_owned());
            }
            let meta = fs::symlink_metadata(installer_path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("installer not a regular file".to_owned());
            }
            Ok(())
        }

        fn launch_installer(&self, work_dir: &Path, installer_path: &Path) -> Result<(), String> {
            if self.fail_launch {
                return Err("CreateProcessW failed".to_owned());
            }
            // Confirm update.zip was already removed before launch.
            assert!(!work_dir.join(STAGED_ARCHIVE_NAME).exists());
            self.launched
                .lock()
                .unwrap()
                .push((work_dir.to_path_buf(), installer_path.to_path_buf()));
            Ok(())
        }

        fn schedule_cleanup(&self, work_dir: &Path, installer_path: &Path) {
            self.scheduled
                .lock()
                .unwrap()
                .push((work_dir.to_path_buf(), installer_path.to_path_buf()));
        }
    }

    fn signed_fixture(
        current_version: &str,
        new_version: &str,
        zip_bytes: &[u8],
    ) -> (Config, MockFetcher) {
        let seed = [7u8; 32];
        let key = SigningKey::from_bytes(&seed);
        let secret_b64 = B64.encode(seed);
        let pub_b64 = B64.encode(key.verifying_key().to_bytes());
        let cfg_json = json!({
            "id": "net.xvv.dingo",
            "version": current_version,
            "url": "https://releases.example.com/latest.json",
            "publicKey": pub_b64,
        });
        let config = parse_and_validate_config(cfg_json.to_string().as_bytes()).unwrap();

        let asset_url = format!("https://releases.example.com/Dingo-{new_version}-windows-x86_64.zip");
        let manifest = json!({
            "id": "net.xvv.dingo",
            "version": new_version,
            "platforms": {
                "windows-x86_64": {
                    "url": asset_url,
                    "sha256": nsh_updater::sha256(zip_bytes),
                    "size": zip_bytes.len(),
                }
            }
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let sig_b64 = nsh_updater::sign(&secret_b64, &manifest_bytes).unwrap();

        let mut fetcher = MockFetcher::new();
        fetcher.insert(&config.manifest_url(), manifest_bytes);
        fetcher.insert(&config.signature_url().unwrap(), sig_b64.into_bytes());
        fetcher.insert(&asset_url, zip_bytes.to_vec());
        (config, fetcher)
    }

    #[test]
    fn uses_verified_staged_archive_without_redownloading() {
        let tmp = TempDir::new();
        let updates_dir = tmp.path().join("updates");
        let stale = updates_dir.join("work-old-stale");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("leftover.exe"), b"old").unwrap();

        let zip_bytes = make_zip(&[("Dingo-1.1.0-windows-x64-setup.exe", b"MZ-installer")]);
        let (config, fetcher) = signed_fixture("1.0.0", "1.1.0", &zip_bytes);

        let env = MockEnv::new(updates_dir.clone());
        *env.staged_bytes.lock().unwrap() = Some(Ok(zip_bytes));

        let outcome = run_install(&config, &fetcher, &env).unwrap();
        assert_eq!(outcome.version, "1.1.0");
        assert!(outcome.used_staged_archive);
        assert_eq!(fetcher.downloads.load(Ordering::SeqCst), 0);
        assert!(!stale.exists(), "stale work dir should be swept");
        assert!(!outcome.work_dir.join(STAGED_ARCHIVE_NAME).exists());
        assert_eq!(
            fs::read(outcome.work_dir.join("Dingo-1.1.0-windows-x64-setup.exe")).unwrap(),
            b"MZ-installer"
        );
        assert_eq!(env.launched.lock().unwrap().len(), 1);
        assert_eq!(env.scheduled.lock().unwrap().len(), 1);
    }

    #[test]
    fn redownloads_when_staged_archive_missing_or_inaccessible_separate_admin() {
        let tmp = TempDir::new();
        let zip_bytes = make_zip(&[("Dingo-1.2.0-windows-x64-setup.exe", b"MZ-fresh")]);
        let (config, fetcher) = signed_fixture("1.0.0", "1.2.0", &zip_bytes);

        // Case 1: missing staged archive (e.g. separate admin %LOCALAPPDATA%).
        let env = MockEnv::new(tmp.path().join("u1"));
        let outcome = run_install(&config, &fetcher, &env).unwrap();
        assert!(!outcome.used_staged_archive);
        assert_eq!(fetcher.downloads.load(Ordering::SeqCst), 1);

        // Case 2: tampered staged archive fails hash check -> falls back to signed feed.
        let env2 = MockEnv::new(tmp.path().join("u2"));
        *env2.staged_bytes.lock().unwrap() = Some(Ok(b"tampered-bytes".to_vec()));
        let outcome2 = run_install(&config, &fetcher, &env2).unwrap();
        assert!(!outcome2.used_staged_archive);
        assert_eq!(fetcher.downloads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn cleans_up_work_dir_on_launch_failure_or_bad_signature() {
        let tmp = TempDir::new();
        let updates_dir = tmp.path().join("updates");
        let zip_bytes = make_zip(&[("Dingo-1.3.0-windows-x64-setup.exe", b"MZ-test")]);
        let (config, mut fetcher) = signed_fixture("1.0.0", "1.3.0", &zip_bytes);

        // Bad signature -> fails before even creating a work dir.
        let sig_url = config.signature_url().unwrap();
        let good_sig = fetcher.files.get(&sig_url).unwrap().clone();
        fetcher.insert(&sig_url, B64.encode([0u8; 64]).into_bytes());
        let env = MockEnv::new(updates_dir.clone());
        assert!(run_install(&config, &fetcher, &env).is_err());
        assert_eq!(fs::read_dir(&updates_dir).unwrap().count(), 0);

        // Good signature, launch fails -> work dir removed cleanly.
        fetcher.insert(&sig_url, good_sig);
        let mut env_fail = MockEnv::new(updates_dir.clone());
        env_fail.fail_launch = true;
        assert!(run_install(&config, &fetcher, &env_fail).is_err());
        assert_eq!(fs::read_dir(&updates_dir).unwrap().count(), 0);
        assert!(env_fail.scheduled.lock().unwrap().is_empty());
    }

    #[test]
    fn rejects_unsigned_config_and_downgrade_and_extra_zip_entries() {
        let unsigned = json!({
            "id": "net.xvv.dingo",
            "version": "1.0.0",
            "url": "https://releases.example.com/latest.json",
        });
        assert!(parse_and_validate_config(unsigned.to_string().as_bytes()).is_err());

        let tmp = TempDir::new();
        let zip_bytes = make_zip(&[("Dingo-1.0.0-windows-x64-setup.exe", b"MZ")]);
        let (config, fetcher) = signed_fixture("2.0.0", "1.0.0", &zip_bytes);
        let env = MockEnv::new(tmp.path().join("u-down"));
        assert!(run_install(&config, &fetcher, &env).is_err());

        let bad_zip = make_zip(&[
            ("Dingo-1.4.0-windows-x64-setup.exe", b"MZ"),
            ("extra.dll", b"evil"),
        ]);
        let (config2, fetcher2) = signed_fixture("1.0.0", "1.4.0", &bad_zip);
        let env2 = MockEnv::new(tmp.path().join("u-extra"));
        assert!(run_install(&config2, &fetcher2, &env2).is_err());
        assert_eq!(fs::read_dir(tmp.path().join("u-extra")).unwrap().count(), 0);
    }

    #[test]
    fn rejects_concurrent_lock_contention() {
        let tmp = TempDir::new();
        let zip_bytes = make_zip(&[("Dingo-1.1.0-windows-x64-setup.exe", b"MZ")]);
        let (config, fetcher) = signed_fixture("1.0.0", "1.1.0", &zip_bytes);
        let mut env = MockEnv::new(tmp.path().join("u-lock"));
        env.fail_lock = true;
        assert!(run_install(&config, &fetcher, &env).is_err());
    }

    #[test]
    fn path_and_command_line_helpers() {
        assert_eq!(
            strip_win_drive_verbatim(r"\\?\C:\Program Files\Dingo").unwrap(),
            r"C:\Program Files\Dingo"
        );
        assert!(strip_win_drive_verbatim(r"\\?\UNC\server\share\Dingo").is_err());
        assert!(strip_win_drive_verbatim(r"\\server\share\Dingo").is_err());

        assert!(is_expected_install_dir(
            r"C:\Program Files",
            r"c:\program files\Dingo"
        ));
        assert!(!is_expected_install_dir(
            r"C:\Program Files",
            r"C:\Program Files\Other"
        ));
        assert!(!is_expected_install_dir(
            r"C:\Program Files",
            r"C:\Program Files\Dingo\sub"
        ));
        assert!(!is_expected_install_dir(
            r"C:\Program Files",
            r"C:\Program Files"
        ));

        let cmd = build_inno_command_line(Path::new(
            r"C:\ProgramData\Dingo\updates\work-1\Dingo-1.1.0-windows-x64-setup.exe",
        ))
        .unwrap();
        assert_eq!(
            cmd,
            format!(
                r#""C:\ProgramData\Dingo\updates\work-1\Dingo-1.1.0-windows-x64-setup.exe" {INNO_SILENT_ARGS}"#
            )
        );
        assert!(build_inno_command_line(Path::new(r#"C:\bad"path\setup.exe"#)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn sweep_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new();
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        let victim_file = victim.join("keep.txt");
        fs::write(&victim_file, b"important").unwrap();

        let updates_dir = tmp.path().join("updates");
        fs::create_dir_all(&updates_dir).unwrap();
        symlink(&victim, updates_dir.join("work-symlink")).unwrap();

        let work_nested = updates_dir.join("work-nested");
        fs::create_dir_all(&work_nested).unwrap();
        symlink(&victim, work_nested.join("inner-link")).unwrap();

        sweep_stale_work_dirs(&updates_dir);
        assert!(!updates_dir.join("work-symlink").exists());
        assert!(!work_nested.exists());
        assert!(victim_file.exists(), "symlink target must never be deleted");
    }
}
