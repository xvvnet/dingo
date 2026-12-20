//! Elevated update orchestration and cross-platform path/cleanup helpers.
//!
//! The helper has **no network access**: it installs only what the unelevated client already
//! fetched and staged (`latest.json`, `latest.json.sig`, `update.pkg` in the caller's
//! `%LOCALAPPDATA%\Dingo\updates`), and it trusts none of it. Everything is copied into a fresh
//! admin-only work directory and verified there against the protected configuration: the
//! signature with its pinned public key, a strictly newer version than the installed one, the
//! platform, the package's SHA-256 and size, and the structure of the package. If anything is
//! missing or wrong it stops with an error; it never downloads anything to make up for it.
//!
//! All privileged OS operations (token elevation checks, ACLs, known folders, non-reparse opens,
//! `CreateProcessW`, reboot-delayed cleanup) live behind `UpdateEnv` in `win.rs` so every
//! verification, link-guard, and cleanup branch is unit-tested on non-Windows hosts.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use nsh_updater::Config;

use crate::shared_update::{
    MAX_ARCHIVE_BYTES, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, STAGED_MANIFEST_NAME,
    STAGED_PACKAGE_NAME, STAGED_SIGNATURE_NAME, install_package, read_bounded, verify_package_file,
    verify_signed_bundle,
};

pub const WORK_DIR_PREFIX: &str = "work-";
pub const EXPECTED_INSTALL_DIR_NAME: &str = "dingo";

/// Fixed Inno Setup arguments passed when launching the verified installer.
///
/// No caller-supplied parameters are ever appended.
pub const INNO_SILENT_ARGS: &str =
    "/SP- /SILENT /SUPPRESSMSGBOXES /CLOSEAPPLICATIONS /NORESTART /DINGOUPDATE=1";

const MAX_DELETE_DEPTH: usize = 8;

const NOT_STAGED: &str = "No downloaded update was found for this account. Download the update in Dingo first, then install it from the same Windows account.";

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

    /// Open one of the three staged files (`name` is one of the fixed `STAGED_*_NAME`s, never a
    /// caller path) in the elevated caller's `%LOCALAPPDATA%\Dingo\updates`, without following
    /// symlinks or reparse points, refusing hard-linked files and anything over `max_bytes`.
    ///
    /// Returns `Ok(None)` when absent, inaccessible (e.g. a standard user approving UAC with a
    /// separate admin account) or rejected as a link.
    fn open_staged_file(&self, name: &str, max_bytes: u64) -> Result<Option<Box<dyn Read>>, String>;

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

/// Execute the authoritative elevated update handoff: stage, verify, launch. No network.
pub fn run_install<E: UpdateEnv>(config: &Config, env: &E) -> Result<InstallOutcome, String> {
    let updates_dir = env.prepare_updates_dir()?;
    let _lock = env.acquire_lock(&updates_dir)?;

    // Sweep stale `work-*` directories left behind by prior runs (ignoring any still in use).
    sweep_stale_work_dirs(&updates_dir);

    // Create a fresh admin-only work directory; removed on any error before the launch.
    let work_dir_path = env.create_work_dir(&updates_dir)?;
    let mut guard = WorkDirGuard::new(work_dir_path.clone());
    let work_dir = guard.path().to_path_buf();

    // Copy the signed feed into the protected directory first and verify it *there*: what is
    // checked is what is used, whatever the user's staging directory changes into afterwards.
    let manifest_path = work_dir.join(STAGED_MANIFEST_NAME);
    let signature_path = work_dir.join(STAGED_SIGNATURE_NAME);
    copy_staged(env, STAGED_MANIFEST_NAME, MAX_MANIFEST_BYTES, &manifest_path)?;
    copy_staged(env, STAGED_SIGNATURE_NAME, MAX_SIGNATURE_BYTES, &signature_path)?;
    let manifest = read_work_file(&manifest_path, MAX_MANIFEST_BYTES)?;
    let signature = read_work_file(&signature_path, MAX_SIGNATURE_BYTES)?;
    let update = verify_signed_bundle(config, &manifest, &signature, false)?;
    let _ = fs::remove_file(&manifest_path);
    let _ = fs::remove_file(&signature_path);

    // The package is copied only as far as the signed size allows, then verified in place.
    let package_path = work_dir.join(STAGED_PACKAGE_NAME);
    let max_package = update
        .size
        .map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
    copy_staged(env, STAGED_PACKAGE_NAME, max_package, &package_path)?;
    verify_package_file(&package_path, &update)?;

    // The setup program itself, in the admin-only work dir (extracted from the archive, or the
    // package renamed).
    let installer_path = install_package(&package_path, &update, &work_dir)?;

    // Remove the package copy immediately to avoid leaving up to 256 MiB of privileged debris.
    let _ = fs::remove_file(&package_path);

    env.verify_extracted_installer(&work_dir, &installer_path)?;
    env.launch_installer(&work_dir, &installer_path)?;

    // Inno Setup is now running; keep work_dir intact until it finishes or the next reboot/run.
    guard.disarm();
    env.schedule_cleanup(&work_dir, &installer_path);

    Ok(InstallOutcome {
        version: update.version,
        installer_name: update.installer_name,
        work_dir: work_dir_path,
    })
}

/// Copies the staged file `name` into `dest` (a new file in the work dir), at most `max_bytes`.
fn copy_staged<E: UpdateEnv>(
    env: &E,
    name: &str,
    max_bytes: u64,
    dest: &Path,
) -> Result<(), String> {
    let mut reader = env
        .open_staged_file(name, max_bytes)?
        .ok_or_else(|| NOT_STAGED.to_owned())?;
    let copied = (|| -> Result<(), String> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .map_err(|e| format!("Failed to create the protected copy of the update: {e}"))?;
        let written = read_bounded(reader.as_mut(), max_bytes, |chunk| {
            out.write_all(chunk)
                .map_err(|e| format!("Failed writing the protected copy of the update: {e}"))
        })?;
        if written == 0 {
            return Err("The downloaded update is empty. Download the update again.".to_owned());
        }
        out.flush()
            .map_err(|e| format!("Failed flushing the protected copy of the update: {e}"))?;
        out.sync_all()
            .map_err(|e| format!("Failed syncing the protected copy of the update: {e}"))
    })();
    drop(reader);
    if copied.is_err() {
        let _ = fs::remove_file(dest);
    }
    copied
}

/// Reads a file the helper itself wrote into its own work dir.
fn read_work_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut file = fs::File::open(path)
        .map_err(|e| format!("Failed to open the protected copy of the update: {e}"))?;
    let mut out = Vec::new();
    read_bounded(&mut file, max_bytes, |chunk| {
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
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

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use uuid::Uuid;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::shared_update::parse_config;

    const SETUP_ZIP_URL: &str = "https://cdn.example.com/Dingo-1.1.0-windows-x86_64.zip";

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

    struct MockEnv {
        updates_dir: PathBuf,
        /// What the caller staged, by file name; absent names are "not staged".
        staged: Mutex<HashMap<String, Vec<u8>>>,
        launched: Mutex<Vec<(PathBuf, PathBuf)>>,
        scheduled: Mutex<Vec<(PathBuf, PathBuf)>>,
        fail_launch: bool,
        fail_lock: bool,
    }

    impl MockEnv {
        fn new(updates_dir: PathBuf) -> Self {
            Self {
                updates_dir,
                staged: Mutex::new(HashMap::new()),
                launched: Mutex::new(Vec::new()),
                scheduled: Mutex::new(Vec::new()),
                fail_launch: false,
                fail_lock: false,
            }
        }

        fn stage(&self, name: &str, bytes: &[u8]) {
            self.staged
                .lock()
                .unwrap()
                .insert(name.to_owned(), bytes.to_vec());
        }

        fn staged_all(&self, fixture: &Fixture) {
            self.stage(STAGED_MANIFEST_NAME, &fixture.manifest);
            self.stage(STAGED_SIGNATURE_NAME, &fixture.signature);
            self.stage(STAGED_PACKAGE_NAME, &fixture.package);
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

        fn open_staged_file(
            &self,
            name: &str,
            max_bytes: u64,
        ) -> Result<Option<Box<dyn Read>>, String> {
            assert!(
                [STAGED_MANIFEST_NAME, STAGED_SIGNATURE_NAME, STAGED_PACKAGE_NAME].contains(&name),
                "the helper asked for a file that is not one of the fixed staged names: {name}"
            );
            match self.staged.lock().unwrap().get(name) {
                Some(bytes) if bytes.len() as u64 <= max_bytes => {
                    Ok(Some(Box::new(Cursor::new(bytes.clone()))))
                }
                Some(_) => Ok(None),
                None => Ok(None),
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
            // The package and the feed copies are gone before the launch; only the installer stays.
            assert!(!work_dir.join(STAGED_PACKAGE_NAME).exists());
            assert!(!work_dir.join(STAGED_MANIFEST_NAME).exists());
            assert!(!work_dir.join(STAGED_SIGNATURE_NAME).exists());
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

    struct Fixture {
        config: Config,
        manifest: Vec<u8>,
        signature: Vec<u8>,
        package: Vec<u8>,
    }

    fn signed_fixture(
        current_version: &str,
        new_version: &str,
        asset_url: &str,
        package: Vec<u8>,
        seed: u8,
    ) -> Fixture {
        // The pinned key is always the key of seed 7; `seed` is whoever signed the feed.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let secret_b64 = B64.encode([seed; 32]);
        let cfg_json = json!({
            "id": "net.xvv.dingo",
            "version": current_version,
            "url": "https://releases.example.com/latest.json",
            "publicKey": B64.encode(key.verifying_key().to_bytes()),
        });
        let config = parse_config(cfg_json.to_string().as_bytes(), false).unwrap();

        let manifest = serde_json::to_vec(&json!({
            "id": "net.xvv.dingo",
            "version": new_version,
            "platforms": {
                "windows-x86_64": {
                    "url": asset_url,
                    "sha256": nsh_updater::sha256(&package),
                    "size": package.len(),
                }
            }
        }))
        .unwrap();
        let signature = nsh_updater::sign(&secret_b64, &manifest).unwrap().into_bytes();
        Fixture {
            config,
            manifest,
            signature,
            package,
        }
    }

    fn zip_fixture(current: &str, new: &str, installer: &[u8]) -> Fixture {
        let package = make_zip(&[(&format!("Dingo-{new}-windows-x64-setup.exe"), installer)]);
        signed_fixture(
            current,
            new,
            &format!("https://cdn.example.com/Dingo-{new}-windows-x86_64.zip"),
            package,
            7,
        )
    }

    fn work_dirs(updates: &Path) -> usize {
        fs::read_dir(updates)
            .map(|d| {
                d.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with(WORK_DIR_PREFIX))
                    .count()
            })
            .unwrap_or(0)
    }

    #[test]
    fn installs_a_staged_zip_update_with_no_network_and_sweeps_stale_work_dirs() {
        let tmp = TempDir::new();
        let updates_dir = tmp.path().join("updates");
        let stale = updates_dir.join("work-old-stale");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("leftover.exe"), b"old").unwrap();

        let fx = zip_fixture("1.0.0", "1.1.0", b"MZ-installer");
        let env = MockEnv::new(updates_dir.clone());
        env.staged_all(&fx);

        let outcome = run_install(&fx.config, &env).unwrap();
        assert_eq!(outcome.version, "1.1.0");
        assert!(!stale.exists(), "stale work dir should be swept");
        assert_eq!(
            fs::read(outcome.work_dir.join("Dingo-1.1.0-windows-x64-setup.exe")).unwrap(),
            b"MZ-installer"
        );
        // Only the installer remains in the work directory.
        assert_eq!(fs::read_dir(&outcome.work_dir).unwrap().count(), 1);
        assert_eq!(env.launched.lock().unwrap().len(), 1);
        assert_eq!(env.scheduled.lock().unwrap().len(), 1);
    }

    #[test]
    fn installs_a_staged_setup_program_package() {
        let tmp = TempDir::new();
        let fx = signed_fixture(
            "1.0.0",
            "1.2.0",
            "https://cdn.example.com/Dingo-1.2.0-windows-x64-setup.exe",
            b"MZ-the-setup-program".to_vec(),
            7,
        );
        let env = MockEnv::new(tmp.path().join("u"));
        env.staged_all(&fx);
        let outcome = run_install(&fx.config, &env).unwrap();
        assert_eq!(
            fs::read(outcome.work_dir.join("Dingo-1.2.0-windows-x64-setup.exe")).unwrap(),
            b"MZ-the-setup-program"
        );
        assert_eq!(fs::read_dir(&outcome.work_dir).unwrap().count(), 1);

        // A "setup program" that is not one is refused.
        let bad = signed_fixture(
            "1.0.0",
            "1.2.0",
            "https://cdn.example.com/Dingo-1.2.0-windows-x64-setup.exe",
            make_zip(&[("Dingo-1.2.0-windows-x64-setup.exe", b"MZ")]),
            7,
        );
        let env = MockEnv::new(tmp.path().join("u-bad"));
        env.staged_all(&bad);
        assert!(run_install(&bad.config, &env).is_err());
        assert_eq!(work_dirs(&tmp.path().join("u-bad")), 0);
    }

    #[test]
    fn never_goes_looking_elsewhere_for_what_was_not_staged() {
        let tmp = TempDir::new();
        let fx = zip_fixture("1.0.0", "1.1.0", b"MZ");
        // Each of the three files missing in turn: an error, a clean updates dir, no launch.
        for missing in [STAGED_MANIFEST_NAME, STAGED_SIGNATURE_NAME, STAGED_PACKAGE_NAME] {
            let updates = tmp.path().join(format!("u-{missing}"));
            let env = MockEnv::new(updates.clone());
            env.staged_all(&fx);
            env.staged.lock().unwrap().remove(missing);
            let err = run_install(&fx.config, &env).unwrap_err();
            assert!(err.contains("No downloaded update"), "{missing}: {err}");
            assert_eq!(work_dirs(&updates), 0, "{missing}");
            assert!(env.launched.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn verifies_signature_version_hash_and_structure_itself() {
        let tmp = TempDir::new();
        let go = |name: &str, fx: &Fixture, tweak: &dyn Fn(&MockEnv)| {
            let updates = tmp.path().join(name);
            let env = MockEnv::new(updates.clone());
            env.staged_all(fx);
            tweak(&env);
            let result = run_install(&fx.config, &env);
            if result.is_err() {
                assert_eq!(work_dirs(&updates), 0, "{name}: nothing left behind");
                assert!(env.launched.lock().unwrap().is_empty(), "{name}");
            }
            result.map(|_| ())
        };
        let fx = zip_fixture("1.0.0", "1.1.0", b"MZ-installer");
        go("ok", &fx, &|_| {}).unwrap();

        // A feed signed by another key.
        let forged = signed_fixture("1.0.0", "1.1.0", SETUP_ZIP_URL, fx.package.clone(), 9);
        let err = go("forged", &forged, &|_| {}).unwrap_err();
        assert!(err.contains("verification failed"), "{err}");
        // A bad signature.
        let err = go("badsig", &fx, &|env| {
            env.stage(STAGED_SIGNATURE_NAME, B64.encode([0u8; 64]).as_bytes());
        })
        .unwrap_err();
        assert!(err.contains("verification failed"), "{err}");
        // A manifest edited after signing.
        let err = go("edited", &fx, &|env| {
            let mut edited = fx.manifest.clone();
            edited.push(b' ');
            env.stage(STAGED_MANIFEST_NAME, &edited);
        })
        .unwrap_err();
        assert!(err.contains("verification failed"), "{err}");
        // A downgrade (or the installed version) is not an update.
        let same = zip_fixture("1.1.0", "1.1.0", b"MZ");
        assert!(go("same", &same, &|_| {}).unwrap_err().contains("No newer"));
        let older = zip_fixture("2.0.0", "1.0.0", b"MZ");
        assert!(go("older", &older, &|_| {}).unwrap_err().contains("No newer"));
        // A swapped or tampered package.
        let err = go("swapped", &fx, &|env| {
            env.stage(STAGED_PACKAGE_NAME, &make_zip(&[("Dingo-1.1.0-windows-x64-setup.exe", b"evil")]));
        })
        .unwrap_err();
        assert!(err.contains("hash mismatch") || err.contains("verification"), "{err}");
        // A package larger than the signed size is cut off, not copied whole.
        let err = go("bigger", &fx, &|env| {
            let mut big = fx.package.clone();
            big.extend_from_slice(&[0u8; 1024]);
            env.stage(STAGED_PACKAGE_NAME, &big);
        })
        .unwrap_err();
        assert!(!err.is_empty());
        // A zip with something besides the setup program (hash matches: it was signed that way).
        let extra = signed_fixture(
            "1.0.0",
            "1.4.0",
            "https://cdn.example.com/Dingo-1.4.0-windows-x86_64.zip",
            make_zip(&[
                ("Dingo-1.4.0-windows-x64-setup.exe", b"MZ"),
                ("extra.dll", b"evil"),
            ]),
            7,
        );
        assert!(go("extra", &extra, &|_| {}).is_err());
    }

    #[test]
    fn cleans_up_the_work_dir_when_the_launch_fails() {
        let tmp = TempDir::new();
        let updates_dir = tmp.path().join("updates");
        let fx = zip_fixture("1.0.0", "1.3.0", b"MZ-test");
        let mut env = MockEnv::new(updates_dir.clone());
        env.staged_all(&fx);
        env.fail_launch = true;
        assert!(run_install(&fx.config, &env).is_err());
        assert_eq!(fs::read_dir(&updates_dir).unwrap().count(), 0);
        assert!(env.scheduled.lock().unwrap().is_empty());
    }

    #[test]
    fn rejects_unsigned_config() {
        let unsigned = json!({
            "id": "net.xvv.dingo",
            "version": "1.0.0",
            "url": "https://releases.example.com/latest.json",
        });
        assert!(parse_config(unsigned.to_string().as_bytes(), false).is_err());
        let github = json!({
            "id": "net.xvv.dingo",
            "version": "1.0.0",
            "github": "xvvnet/dingo",
        });
        assert!(parse_config(github.to_string().as_bytes(), false).is_err());
    }

    #[test]
    fn rejects_concurrent_lock_contention() {
        let tmp = TempDir::new();
        let fx = zip_fixture("1.0.0", "1.1.0", b"MZ");
        let mut env = MockEnv::new(tmp.path().join("u-lock"));
        env.staged_all(&fx);
        env.fail_lock = true;
        assert!(run_install(&fx.config, &env).is_err());
        assert!(env.launched.lock().unwrap().is_empty());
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
