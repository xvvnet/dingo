//! Windows app update download and elevated install handoff.
//!
//! On Windows, `Dingo.exe` (standard user) and `DingoService.exe` (SCM service) live side by side
//! under protected `Program Files\Dingo` and must be updated together via the Inno Setup
//! installer rather than an ordinary in-place NSH file swap.
//!
//! Security model:
//! - Reads `nsh/assets/nsh-updater.json` adjacent to the running executable and requires a pinned
//!   Ed25519 `publicKey` (unsigned feeds are rejected).
//! - **The unelevated client does all the networking, through one transport.** `Dingo.exe` gets the
//!   original `latest.json` and `latest.json.sig` (from the configured Dingo server's proxy of the
//!   official feed, or, with no server configured, from the official GitHub release) and the
//!   package they name, via the [`Source`] it is given (`dingo_core::update_proxy`). Nothing falls
//!   back to the other source, and a request or signature failure is reported as is.
//! - The manifest is verified with `nsh-updater` 0.10.0 against platform `windows-x86_64` and a
//!   strictly newer semver version. The package is either the `.zip` archive holding exactly the
//!   setup program (the auto-update asset) or `Dingo-<version>-windows-x64-setup.exe` itself; its
//!   SHA-256 and size are verified while it is written.
//! - The verified triple (`latest.json`, `latest.json.sig`, `update.pkg`) is staged under
//!   `%LOCALAPPDATA%\Dingo\updates` (nothing is ever extracted or run there).
//! - On explicit `"install"` click it re-verifies the staged triple offline, confirms the running
//!   executable resides in a non-reparse-point subdirectory of `Program Files` with a
//!   non-reparse-point sibling `DingoUpdate.exe`, and invokes `ShellExecuteExW` with verb
//!   `"runas"` and the fixed literal argument `"--install-update"` (no paths, URLs or keys, and no
//!   unattended elevation).
//! - The elevated `DingoUpdate.exe --install-update` has **no network code**. It copies the staged
//!   triple into an admin-only directory under `%ProgramData%`, re-verifies the signature against
//!   the public key of the protected configuration, the version against the installed one, the
//!   package's SHA-256 and structure there, and only then launches the setup program and exits so
//!   Inno Setup can replace both binaries without a reboot. Anything missing or wrong stops it
//!   with an error; it never fetches anything to make up for it.

use serde::{Deserialize, Serialize};

/// Action accepted by the Windows update entrypoint (`"download"`, `"install"`, or `"cleanup"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateAction {
    Download,
    Install,
    Cleanup,
}

impl UpdateAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Install => "install",
            Self::Cleanup => "cleanup",
        }
    }

    pub fn parse(action: &str) -> Result<Self, String> {
        match action {
            "download" => Ok(Self::Download),
            "install" => Ok(Self::Install),
            "cleanup" => Ok(Self::Cleanup),
            _ => Err(
                "Unsupported Windows update action; expected \"download\", \"install\" or \"cleanup\"."
                    .to_owned(),
            ),
        }
    }
}

/// Result returned by a Windows update operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UpdateResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
        }
    }

    pub fn from_result(result: Result<(), String>) -> Self {
        match result {
            Ok(()) => Self::ok(),
            Err(message) => Self::err(message),
        }
    }
}

fn format_response(response: &UpdateResponse) -> String {
    serde_json::to_string(response)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"Failed to serialize update response."}"#.into())
}

#[cfg(test)]
fn format_result(result: Result<(), String>) -> String {
    format_response(&UpdateResponse::from_result(result))
}

/// Takes a piece of a body: its byte offset in the resource, the bytes, and the resource's total
/// size if known.
pub type FetchSink<'a> = &'a mut dyn FnMut(u64, &[u8], Option<u64>) -> Result<(), String>;

/// The one way the client reaches the network: gets `url` from byte `from` on into the sink. It is
/// `dingo_core::update_proxy::fetch` bound to the configured Dingo server, so it refuses every URL
/// that source does not allow.
pub type Fetch = dyn Fn(&str, u64, FetchSink<'_>) -> Result<(), String> + Sync;

/// Where an update comes from, decided by the caller (the configured Dingo server, or none).
pub struct Source<'a> {
    /// The manifest URL to ask instead of the packaged official one: the Dingo server's. `Ok(None)`:
    /// no server is configured and the packaged official URL is used. `Err`: it could not be
    /// decided (a server that cannot serve updates), which fails a download rather than falling
    /// back to the official source.
    pub feed: Result<Option<String>, String>,
    pub fetch: &'a Fetch,
}

/// Handle a typed synchronous Windows update request (`Download`, `Install`, or `Cleanup`).
///
/// Intended to be invoked on a blocking worker thread from `Dingo.windowsUpdate(action)`.
pub fn handle(action: UpdateAction, source: &Source<'_>) -> UpdateResponse {
    #[cfg(target_os = "windows")]
    {
        UpdateResponse::from_result(imp::handle_action(action, source))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (action, source);
        UpdateResponse::err("Windows updates are only supported on Windows.")
    }
}

/// Handle a synchronous Windows update request (`"download"`, `"install"` or `"cleanup"`).
///
/// Compatibility JSON wrapper retained for string-based callers. Returns a JSON object string
/// `{"ok":true}` or `{"ok":false,"error":"..."}`.
pub fn request(action: &str, source: &Source<'_>) -> String {
    #[cfg(target_os = "windows")]
    {
        let response = match UpdateAction::parse(action) {
            Ok(action) => handle(action, source),
            Err(message) => UpdateResponse::err(message),
        };
        format_response(&response)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (action, source);
        format_response(&UpdateResponse::err(
            "Windows updates are only supported on Windows.",
        ))
    }
}

#[cfg(any(
    target_os = "windows",
    all(
        test,
        not(target_arch = "wasm32"),
        not(target_os = "ios"),
        not(target_os = "android")
    )
))]
pub use imp::{
    MAX_ARCHIVE_BYTES, MAX_CONFIG_BYTES, MAX_INSTALLER_BYTES, MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_BYTES, PackageKind, STAGED_MANIFEST_NAME, STAGED_PACKAGE_NAME,
    STAGED_SIGNATURE_NAME, VerifiedUpdate, expected_installer_name, install_package, parse_config,
    read_bounded, verify_package_file, verify_signed_bundle,
};

#[cfg(any(
    target_os = "windows",
    all(
        test,
        not(target_arch = "wasm32"),
        not(target_os = "ios"),
        not(target_os = "android")
    )
))]
#[allow(dead_code)]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "windows")]
    use std::sync::{Mutex, TryLockError};

    use nsh_updater::{Config, Download};
    use url::{Host, Url};
    use zip::{CompressionMethod, ZipArchive};

    #[allow(unused_imports)]
    use super::{Fetch, Source, UpdateAction};

    pub const TARGET_PLATFORM: &str = "windows-x86_64";
    const HELPER_EXE_NAME: &str = "DingoUpdate.exe";
    #[cfg(target_os = "windows")]
    const INSTALL_UPDATE_ARG: &str = "--install-update";
    #[cfg(target_os = "windows")]
    const STAGING_DIR_COMPONENTS: &[&str] = &["Dingo", "updates"];
    /// The verified feed and package of one update, as the client stages them for the helper.
    pub const STAGED_MANIFEST_NAME: &str = "latest.json";
    pub const STAGED_SIGNATURE_NAME: &str = "latest.json.sig";
    pub const STAGED_PACKAGE_NAME: &str = "update.pkg";
    const STAGED_PART_NAME: &str = "update.pkg.part";
    /// Earlier releases staged the archive as `update.zip`; those leftovers are removed.
    const LEGACY_STAGED_NAMES: &[&str] = &["update.zip", "update.zip.part"];
    #[cfg(target_os = "windows")]
    const STAGING_LOCK_NAME: &str = "download.lock";
    const CONFIG_REL_COMPONENTS: &[&str] = &["nsh", "assets", "nsh-updater.json"];

    pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
    pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
    pub const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
    pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
    pub const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_VERSION_LEN: usize = 128;
    const COPY_BUF_SIZE: usize = 64 * 1024;

    #[cfg(target_os = "windows")]
    static UPDATE_LOCK: Mutex<()> = Mutex::new(());

    /// What the signed manifest says the package is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PackageKind {
        /// A `.zip` holding exactly `Dingo-<version>-windows-x64-setup.exe`.
        Zip,
        /// `Dingo-<version>-windows-x64-setup.exe` itself.
        Setup,
    }

    /// Verified release metadata produced from a signed `latest.json` manifest.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VerifiedUpdate {
        pub version: String,
        pub url: String,
        pub sha256: String,
        pub size: Option<u64>,
        pub installer_name: String,
        pub kind: PackageKind,
    }

    pub(crate) trait HttpFetcher {
        fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String>;
        fn download_to_writer(
            &self,
            url: &str,
            max_bytes: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
        ) -> Result<u64, String>;
    }

    pub(crate) trait ElevatedLauncher {
        fn launch_install_update(&self, helper_exe: &Path, working_dir: &Path)
        -> Result<(), String>;
    }

    /// [`HttpFetcher`] over the caller's [`Fetch`]: whole bodies from offset `0`, bounded.
    struct TransportFetcher<'a> {
        fetch: &'a Fetch,
    }

    impl TransportFetcher<'_> {
        fn run(
            &self,
            url: &str,
            max_bytes: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
        ) -> Result<u64, String> {
            let mut received: u64 = 0;
            (self.fetch)(url, 0, &mut |at, chunk, total| {
                if at != received {
                    return Err("Update server sent data out of order.".to_owned());
                }
                if total.is_some_and(|total| total > max_bytes) {
                    return Err(format!(
                        "Update response exceeds maximum allowed size ({max_bytes} bytes)."
                    ));
                }
                received = received.saturating_add(chunk.len() as u64);
                if received > max_bytes {
                    return Err(format!(
                        "Update payload exceeds maximum allowed size ({max_bytes} bytes)."
                    ));
                }
                sink(chunk)
            })?;
            Ok(received)
        }
    }

    impl HttpFetcher for TransportFetcher<'_> {
        fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
            let mut out = Vec::new();
            self.run(url, max_bytes, &mut |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            })?;
            Ok(out)
        }

        fn download_to_writer(
            &self,
            url: &str,
            max_bytes: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
        ) -> Result<u64, String> {
            self.run(url, max_bytes, sink)
        }
    }

    pub fn read_bounded<R: Read + ?Sized>(
        reader: &mut R,
        max_bytes: u64,
        mut sink: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<u64, String> {
        let mut buf = [0u8; COPY_BUF_SIZE];
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("Failed reading update data: {e}"))?;
            if n == 0 {
                return Ok(total);
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                return Err(format!(
                    "Update payload exceeds maximum allowed size ({max_bytes} bytes)."
                ));
            }
            sink(&buf[..n])?;
        }
    }

    /// Holds the cross-process lock of the client's staging directory (Windows: an exclusive
    /// share-mode-0 handle on `download.lock`, released with the process or at drop).
    #[cfg(target_os = "windows")]
    struct StagingLock(#[allow(dead_code)] File);

    #[cfg(target_os = "windows")]
    impl StagingLock {
        fn acquire(staging_dir: &Path) -> Result<Self, String> {
            use std::os::windows::fs::OpenOptionsExt;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(staging_dir.join(STAGING_LOCK_NAME))
                .map_err(|e| {
                    if e.raw_os_error() == Some(32) {
                        "Another update operation is already in progress.".to_owned()
                    } else {
                        format!("Failed to lock the update staging directory: {e}")
                    }
                })?;
            Ok(Self(file))
        }
    }

    #[cfg(target_os = "windows")]
    pub(super) fn handle_action(action: UpdateAction, source: &Source<'_>) -> Result<(), String> {
        let _guard = match UPDATE_LOCK.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err("Another update operation is already in progress.".to_owned());
            }
        };

        let staging_dir = win::staging_dir()?;
        match action {
            UpdateAction::Download => {
                let install_dir = win::current_install_dir()?;
                let config = load_config(&install_dir, false)?;
                // A failure to name the configured server's feed stops here: never the official one.
                let feed = source.feed.clone()?;
                let config = config_with_feed(&config, feed.as_deref())?;
                let fetcher = TransportFetcher { fetch: source.fetch };
                prepare_staging_dir(&staging_dir)?;
                let _staging = StagingLock::acquire(&staging_dir)?;
                download_update_with(&config, &staging_dir, &fetcher, feed.is_some()).map(|_| ())
            }
            UpdateAction::Install => {
                let install_dir = win::resolve_protected_install_dir()?;
                let helper_exe = win::verify_protected_helper_exe(&install_dir)?;
                let config = load_config(&install_dir, false)?;
                prepare_staging_dir(&staging_dir)?;
                let _staging = StagingLock::acquire(&staging_dir)?;
                let launcher = win::ShellExecuteLauncher;
                install_update_with(&config, &staging_dir, &helper_exe, &install_dir, &launcher)
            }
            UpdateAction::Cleanup => {
                prepare_staging_dir(&staging_dir)?;
                let _staging = StagingLock::acquire(&staging_dir)?;
                clear_staging(&staging_dir)
            }
        }
    }

    pub(crate) fn validate_update_url(raw: &str, allow_loopback_http: bool) -> Result<Url, String> {
        let url = Url::parse(raw).map_err(|e| format!("Invalid update URL: {e}"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err("Update URL must not contain credentials.".to_owned());
        }
        let Some(host) = url.host() else {
            return Err("Update URL must include a host.".to_owned());
        };
        match url.scheme() {
            "https" => Ok(url),
            "http" if allow_loopback_http && is_loopback_host(&host) => Ok(url),
            _ => Err("Update URL must use HTTPS.".to_owned()),
        }
    }

    fn is_loopback_host(host: &Host<&str>) -> bool {
        match host {
            Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
            Host::Ipv4(ip) => ip.is_loopback(),
            Host::Ipv6(ip) => ip.is_loopback(),
        }
    }

    fn is_valid_sha256_hex(value: &str) -> bool {
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Return the exact expected installer name: `Dingo-<version>-windows-x64-setup.exe`. In a
    /// `.zip` package it is the only entry; as a package it is the file itself.
    pub fn expected_installer_name(version: &str) -> Result<String, String> {
        if version.is_empty()
            || version.len() > MAX_VERSION_LEN
            || version.contains("..")
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return Err(format!("Unsupported update version string: {version:?}"));
        }
        Ok(format!("Dingo-{version}-windows-x64-setup.exe"))
    }

    pub(crate) fn load_config(
        install_dir: &Path,
        allow_loopback_http: bool,
    ) -> Result<Config, String> {
        let mut cursor = install_dir.to_path_buf();
        for (idx, part) in CONFIG_REL_COMPONENTS.iter().enumerate() {
            cursor.push(part);
            let is_last = idx + 1 == CONFIG_REL_COMPONENTS.len();
            let meta = fs::symlink_metadata(&cursor).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    "Update configuration (nsh/assets/nsh-updater.json) not found.".to_owned()
                } else {
                    format!("Failed to inspect update configuration: {e}")
                }
            })?;
            if is_symlink_or_reparse(&meta) {
                return Err("Update configuration path must not be a symbolic link.".to_owned());
            }
            if is_last && !meta.is_file() {
                return Err("Update configuration path is not a regular file.".to_owned());
            }
            if !is_last && !meta.is_dir() {
                return Err("Update configuration directory is invalid.".to_owned());
            }
            if meta.len() > MAX_CONFIG_BYTES && is_last {
                return Err("Update configuration exceeds maximum allowed size.".to_owned());
            }
        }

        let mut file = File::open(&cursor)
            .map_err(|e| format!("Failed to open update configuration: {e}"))?;
        let mut bytes = Vec::new();
        read_bounded(&mut file, MAX_CONFIG_BYTES, |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })?;
        parse_config(&bytes, allow_loopback_http)
    }

    /// Parse `nsh-updater.json` bytes and require a pinned Ed25519 public key plus a feed.
    pub fn parse_config(bytes: &[u8], allow_loopback_http: bool) -> Result<Config, String> {
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err("Update configuration exceeds maximum allowed size.".to_owned());
        }
        let config =
            Config::parse(bytes).map_err(|e| format!("Invalid update configuration: {e}"))?;
        if !config.has_source() {
            return Err("Update configuration does not specify a release source.".to_owned());
        }
        if config.public_key.is_none() || config.signature_url().is_none() {
            return Err(
                "Update configuration must include a pinned publicKey for signed updates."
                    .to_owned(),
            );
        }
        validate_update_url(&config.manifest_url(), allow_loopback_http)?;
        if let Some(sig_url) = config.signature_url() {
            validate_update_url(&sig_url, allow_loopback_http)?;
        }
        Ok(config)
    }

    /// `config` with the manifest at `feed` (the Dingo server's) in place of the packaged one. The
    /// packaged public key still verifies it. `None`: `config` as it is.
    pub(crate) fn config_with_feed(config: &Config, feed: Option<&str>) -> Result<Config, String> {
        let Some(feed) = feed else {
            return Ok(config.clone());
        };
        validate_update_url(feed, true)?;
        let mut selected = config.clone();
        selected.github = None;
        selected.url = Some(feed.to_owned());
        selected.channels.clear();
        Ok(selected)
    }

    /// Verifies a signed manifest for this machine: the signature against `config`'s pinned key, a
    /// strictly newer version than `config`'s, platform `windows-x86_64`, a SHA-256 and a package
    /// kind this updater installs. Pure: no file or network access.
    pub fn verify_signed_bundle(
        config: &Config,
        manifest: &[u8],
        signature: &[u8],
        allow_loopback_http: bool,
    ) -> Result<VerifiedUpdate, String> {
        if manifest.len() as u64 > MAX_MANIFEST_BYTES || signature.len() as u64 > MAX_SIGNATURE_BYTES
        {
            return Err("Update manifest or signature exceeds the maximum allowed size.".to_owned());
        }
        if !config.has_source() {
            return Err("Update configuration does not specify a release source.".to_owned());
        }
        if config.public_key.is_none() {
            return Err(
                "Update configuration must include a pinned publicKey for signed updates."
                    .to_owned(),
            );
        }
        let available = config
            .check(manifest, Some(signature), TARGET_PLATFORM)
            .map_err(|e| format!("Update verification failed: {e}"))?
            .ok_or_else(|| "No newer Windows update is available.".to_owned())?;

        let raw_sha = available
            .sha256
            .as_deref()
            .ok_or_else(|| "Update manifest is missing the package SHA-256 hash.".to_owned())?;
        if !is_valid_sha256_hex(raw_sha) {
            return Err("Update manifest contains an invalid SHA-256 hash.".to_owned());
        }
        if let Some(size) = available.size
            && (size == 0 || size > MAX_ARCHIVE_BYTES)
        {
            return Err(format!("Update package size ({size} bytes) is out of bounds."));
        }

        let installer_name = expected_installer_name(&available.version)?;
        let asset_url = validate_update_url(&available.url, allow_loopback_http)?;
        let kind = package_kind(&asset_url, &installer_name)?;
        Ok(VerifiedUpdate {
            version: available.version,
            url: available.url,
            sha256: raw_sha.to_ascii_lowercase(),
            size: available.size,
            installer_name,
            kind,
        })
    }

    /// The package kind its URL names: a `.zip`, or exactly the setup program of this version.
    fn package_kind(url: &Url, installer_name: &str) -> Result<PackageKind, String> {
        let file = url
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .unwrap_or_default();
        if file.to_ascii_lowercase().ends_with(".zip") {
            Ok(PackageKind::Zip)
        } else if file == installer_name {
            Ok(PackageKind::Setup)
        } else {
            Err(format!(
                "Windows update asset must be a .zip archive or {installer_name}."
            ))
        }
    }

    /// Makes sure `staging_dir` exists and is a real directory (not a link).
    pub(crate) fn prepare_staging_dir(staging_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(staging_dir)
            .map_err(|e| format!("Failed to create update staging directory: {e}"))?;
        let meta = fs::symlink_metadata(staging_dir)
            .map_err(|e| format!("Failed to inspect update staging directory: {e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err("Update staging directory is invalid.".to_owned());
        }
        Ok(())
    }

    /// Removes every file of a staged update, including a half-written one and what earlier
    /// releases left behind. Links are removed, never followed.
    pub(crate) fn clear_staging(staging_dir: &Path) -> Result<(), String> {
        for name in [
            STAGED_PACKAGE_NAME,
            STAGED_PART_NAME,
            STAGED_MANIFEST_NAME,
            STAGED_SIGNATURE_NAME,
        ]
        .iter()
        .chain(LEGACY_STAGED_NAMES)
        {
            remove_if_exists(&staging_dir.join(name))?;
        }
        remove_temp_files(staging_dir);
        Ok(())
    }

    /// `latest.json.tmp`-style files of an interrupted write.
    fn remove_temp_files(staging_dir: &Path) {
        let Ok(entries) = fs::read_dir(staging_dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_str().is_some_and(|n| n.ends_with(".tmp")) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Reads a staged file whole without following links; `Ok(None)` when it is absent.
    fn read_staged_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed to inspect staged update file: {e}")),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("Staged update file is not a regular file.".to_owned());
        }
        if meta.len() > max_bytes {
            return Err("Staged update file exceeds the maximum allowed size.".to_owned());
        }
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open staged update file: {e}"))?;
        let mut out = Vec::new();
        read_bounded(&mut file, max_bytes, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(Some(out))
    }

    /// Writes `bytes` to `path` through a temporary file, so a reader sees all of it or none.
    fn write_staged_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
        let tmp = path.with_extension(match path.extension().and_then(|e| e.to_str()) {
            Some(ext) => format!("{ext}.tmp"),
            None => "tmp".to_owned(),
        });
        remove_if_exists(&tmp)?;
        let result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("Failed to stage update file: {e}"))?;
            file.write_all(bytes)
                .map_err(|e| format!("Failed writing staged update file: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Failed syncing staged update file: {e}"))
        })();
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        replace_file(&tmp, path)
    }

    /// The staged triple, if it is whole and is exactly this verified update.
    fn staged_matches(
        staging_dir: &Path,
        manifest: &[u8],
        signature: &[u8],
        update: &VerifiedUpdate,
    ) -> bool {
        let same = |name: &str, expected: &[u8], max: u64| {
            read_staged_file(&staging_dir.join(name), max)
                .ok()
                .flatten()
                .is_some_and(|staged| staged == expected)
        };
        same(STAGED_MANIFEST_NAME, manifest, MAX_MANIFEST_BYTES)
            && same(STAGED_SIGNATURE_NAME, signature, MAX_SIGNATURE_BYTES)
            && verify_package_file(&staging_dir.join(STAGED_PACKAGE_NAME), update).is_ok()
    }

    /// Gets the signed feed and the package it names through `fetcher`, verifies them, and stages
    /// the triple. `allow_loopback_feed`: the feed is the configured Dingo server's (which may be
    /// plain HTTP on loopback).
    pub(crate) fn download_update_with(
        config: &Config,
        staging_dir: &Path,
        fetcher: &dyn HttpFetcher,
        allow_loopback_feed: bool,
    ) -> Result<VerifiedUpdate, String> {
        let allow_loopback_feed = allow_loopback_feed || cfg!(test);
        if !config.has_source() {
            return Err("Update configuration does not specify a release source.".to_owned());
        }
        let sig_url = config.signature_url().ok_or_else(|| {
            "Update configuration must include a pinned publicKey for signed updates.".to_owned()
        })?;
        let manifest_url = config.manifest_url();
        validate_update_url(&manifest_url, allow_loopback_feed)?;
        validate_update_url(&sig_url, allow_loopback_feed)?;

        let manifest = fetcher.get_bytes(&manifest_url, MAX_MANIFEST_BYTES)?;
        let signature = fetcher.get_bytes(&sig_url, MAX_SIGNATURE_BYTES)?;
        let update = verify_signed_bundle(config, &manifest, &signature, cfg!(test))?;

        prepare_staging_dir(staging_dir)?;
        if staged_matches(staging_dir, &manifest, &signature, &update) {
            return Ok(update);
        }
        // Whatever is staged is another update, or damaged: it must not be mistaken for this one.
        clear_staging(staging_dir)?;

        let part_path = staging_dir.join(STAGED_PART_NAME);
        let mut part_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
            .map_err(|e| format!("Failed to create temporary update file: {e}"))?;

        let max_bytes = update
            .size
            .map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
        let mut verifier = Download::new(&update.sha256, update.size);

        let download_result = (|| -> Result<(), String> {
            let written = fetcher.download_to_writer(&update.url, max_bytes, &mut |chunk| {
                verifier
                    .update(chunk)
                    .map_err(|e| format!("Update download verification failed: {e}"))?;
                part_file
                    .write_all(chunk)
                    .map_err(|e| format!("Failed writing update package: {e}"))
            })?;
            if written == 0 {
                return Err("Downloaded update package is empty.".to_owned());
            }
            part_file
                .flush()
                .map_err(|e| format!("Failed flushing update package: {e}"))?;
            part_file
                .sync_all()
                .map_err(|e| format!("Failed syncing update package: {e}"))?;
            verifier
                .finish()
                .map_err(|e| format!("Update package hash verification failed: {e}"))?;
            Ok(())
        })();

        drop(part_file);

        if let Err(err) = download_result {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
        if let Err(err) = verify_package_file(&part_path, &update) {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }

        // The package first, the feed that names it last: the helper needs all three.
        replace_file(&part_path, &staging_dir.join(STAGED_PACKAGE_NAME))?;
        let staged = write_staged_file(&staging_dir.join(STAGED_MANIFEST_NAME), &manifest)
            .and_then(|()| write_staged_file(&staging_dir.join(STAGED_SIGNATURE_NAME), &signature));
        if let Err(err) = staged {
            let _ = clear_staging(staging_dir);
            return Err(err);
        }
        Ok(update)
    }

    /// Re-verifies the staged update offline and, if it is whole, asks for the elevated install.
    pub(crate) fn install_update_with(
        config: &Config,
        staging_dir: &Path,
        helper_exe: &Path,
        working_dir: &Path,
        launcher: &dyn ElevatedLauncher,
    ) -> Result<(), String> {
        const MISSING: &str = "Downloaded update is missing or does not match a signed release. Download the update again.";
        let read = |name: &str, max: u64| {
            read_staged_file(&staging_dir.join(name), max)
                .ok()
                .flatten()
                .ok_or_else(|| MISSING.to_owned())
        };
        let manifest = read(STAGED_MANIFEST_NAME, MAX_MANIFEST_BYTES)?;
        let signature = read(STAGED_SIGNATURE_NAME, MAX_SIGNATURE_BYTES)?;
        let update = verify_signed_bundle(config, &manifest, &signature, cfg!(test))
            .map_err(|_| MISSING.to_owned())?;
        if verify_package_file(&staging_dir.join(STAGED_PACKAGE_NAME), &update).is_err() {
            return Err(MISSING.to_owned());
        }

        if helper_exe.file_name().and_then(|n| n.to_str()) != Some(HELPER_EXE_NAME) {
            return Err("Invalid elevated helper executable name.".to_owned());
        }

        launcher.launch_install_update(helper_exe, working_dir)
    }

    /// Verify that `path` is a non-symlink regular file that is exactly the package the signed
    /// manifest names (SHA-256, size, and the structure its kind requires).
    pub fn verify_package_file(path: &Path, update: &VerifiedUpdate) -> Result<(), String> {
        verify_archive_hash_and_size(path, &update.sha256, update.size)?;
        match update.kind {
            PackageKind::Zip => {
                verify_zip_archive(path, &update.installer_name)?;
            }
            PackageKind::Setup => verify_setup_file(path)?,
        }
        Ok(())
    }

    /// A setup program starts with the DOS header `MZ` (and is not an archive).
    fn verify_setup_file(path: &Path) -> Result<(), String> {
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open staged update package: {e}"))?;
        let mut magic = [0u8; 2];
        file.read_exact(&mut magic)
            .map_err(|_| "Staged update package is too small to be a setup program.".to_owned())?;
        if &magic != b"MZ" {
            return Err("Staged update package is not a Windows setup program.".to_owned());
        }
        Ok(())
    }

    /// Verify that `path` is a non-symlink regular file whose SHA-256 and optional size match the
    /// signed manifest.
    pub fn verify_archive_hash_and_size(
        path: &Path,
        expected_sha256: &str,
        expected_size: Option<u64>,
    ) -> Result<u64, String> {
        if !is_valid_sha256_hex(expected_sha256) {
            return Err("Expected SHA-256 hash is invalid.".to_owned());
        }
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Failed to inspect staged update package: {e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("Staged update package is not a regular file.".to_owned());
        }
        if meta.len() == 0 || meta.len() > MAX_ARCHIVE_BYTES {
            return Err("Staged update package size is out of bounds.".to_owned());
        }
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open staged update package: {e}"))?;
        let mut verifier = Download::new(expected_sha256, expected_size);
        let max_bytes = expected_size.map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
        let total = read_bounded(&mut file, max_bytes, |chunk| {
            verifier
                .update(chunk)
                .map(|_| ())
                .map_err(|e| format!("Staged package verification failed: {e}"))
        })?;
        verifier
            .finish()
            .map_err(|e| format!("Staged package hash mismatch: {e}"))?;
        Ok(total)
    }

    /// Verify that `archive_path` is a valid `.zip` containing strictly one regular file named
    /// `expected_installer`, and decompress-check its stream (CRC32 + exact size) in memory
    /// without writing the installer to disk.
    pub fn verify_zip_archive(archive_path: &Path, expected_installer: &str) -> Result<u64, String> {
        inspect_single_entry_zip(archive_path, expected_installer, |_, _| Ok(()))
    }

    /// Turns the verified package at `package_path` into `dest_dir/<installer_name>` and returns
    /// that path: a `.zip`'s sole entry is extracted, a setup program is moved into place.
    ///
    /// Callers running elevated MUST pass a freshly created admin-only `dest_dir` (e.g. under
    /// `%ProgramData%\Dingo\updates\`) holding the package they already verified there; a
    /// `Setup` package is consumed (renamed), a `Zip` is left for the caller to delete.
    pub fn install_package(
        package_path: &Path,
        update: &VerifiedUpdate,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        match update.kind {
            PackageKind::Zip => {
                verify_and_extract_installer(package_path, &update.installer_name, dest_dir)
            }
            PackageKind::Setup => {
                let dir_meta = fs::symlink_metadata(dest_dir)
                    .map_err(|e| format!("Failed to inspect destination directory: {e}"))?;
                if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
                    return Err("Destination directory is invalid.".to_owned());
                }
                if package_path.parent() != Some(dest_dir) {
                    return Err("The setup package must be inside the destination directory.".to_owned());
                }
                let dest_path = dest_dir.join(&update.installer_name);
                if fs::symlink_metadata(&dest_path).is_ok() {
                    return Err("The setup program already exists in the staging directory.".to_owned());
                }
                fs::rename(package_path, &dest_path)
                    .map_err(|e| format!("Failed to prepare the setup program: {e}"))?;
                Ok(dest_path)
            }
        }
    }

    /// Verify `archive_path` and extract its sole `expected_installer` entry into `dest_dir`.
    pub fn verify_and_extract_installer(
        archive_path: &Path,
        expected_installer: &str,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        let dir_meta = fs::symlink_metadata(dest_dir)
            .map_err(|e| format!("Failed to inspect destination directory: {e}"))?;
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            return Err("Destination directory is invalid.".to_owned());
        }
        let dest_path = dest_dir.join(expected_installer);
        let mut out_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest_path)
            .map_err(|e| format!("Failed to create extracted installer file: {e}"))?;

        let result = inspect_single_entry_zip(archive_path, expected_installer, |chunk, _| {
            out_file
                .write_all(chunk)
                .map_err(|e| format!("Failed writing extracted installer: {e}"))
        })
        .and_then(|_| {
            out_file
                .flush()
                .map_err(|e| format!("Failed flushing extracted installer: {e}"))?;
            out_file
                .sync_all()
                .map_err(|e| format!("Failed syncing extracted installer: {e}"))?;
            Ok(())
        });

        drop(out_file);
        if let Err(err) = result {
            let _ = fs::remove_file(&dest_path);
            return Err(err);
        }
        Ok(dest_path)
    }

    fn inspect_single_entry_zip(
        archive_path: &Path,
        expected_installer: &str,
        mut on_chunk: impl FnMut(&[u8], u64) -> Result<(), String>,
    ) -> Result<u64, String> {
        if expected_installer.is_empty()
            || expected_installer.contains('/')
            || expected_installer.contains('\\')
            || expected_installer.contains("..")
            || expected_installer.contains(':')
        {
            return Err("Invalid expected installer filename.".to_owned());
        }
        let file =
            File::open(archive_path).map_err(|e| format!("Failed to open update archive: {e}"))?;
        let mut archive =
            ZipArchive::new(file).map_err(|e| format!("Invalid .zip update archive: {e}"))?;
        if archive.is_empty() {
            return Err("Update archive is empty.".to_owned());
        }
        if archive.len() != 1 {
            return Err("Update archive must contain only the Windows installer.".to_owned());
        }
        let mut entry = archive
            .by_index(0)
            .map_err(|e| format!("Failed reading update archive entry: {e}"))?;
        if entry.is_dir() || entry.is_symlink() {
            return Err("Update archive entry must be a regular file.".to_owned());
        }
        let entry_name = entry
            .name()
            .map_err(|e| format!("Invalid update archive entry name: {e}"))?;
        let enclosed_matches = entry
            .enclosed_name()
            .and_then(|p| p.to_str().map(str::to_owned))
            .as_deref()
            == Some(expected_installer);
        if entry_name != expected_installer || !enclosed_matches {
            return Err(format!(
                "Update archive must contain only {expected_installer}."
            ));
        }
        if !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err("Update archive uses an unsupported compression method.".to_owned());
        }
        let declared_size = entry.size();
        if declared_size == 0 || declared_size > MAX_INSTALLER_BYTES {
            return Err("Update installer size is out of bounds.".to_owned());
        }
        let limit = declared_size.min(MAX_INSTALLER_BYTES);
        let actual_size = read_bounded(&mut entry, limit, |chunk| on_chunk(chunk, limit))?;
        if actual_size != declared_size {
            return Err("Update installer size does not match archive header.".to_owned());
        }
        Ok(actual_size)
    }

    fn remove_if_exists(path: &Path) -> Result<(), String> {
        match fs::symlink_metadata(path) {
            Ok(_) => fs::remove_file(path)
                .map_err(|e| format!("Failed to remove temporary update file: {e}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed to inspect temporary update file: {e}")),
        }
    }

    fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
        if fs::rename(from, to).is_ok() {
            return Ok(());
        }
        remove_if_exists(to)?;
        fs::rename(from, to).map_err(|e| {
            let _ = fs::remove_file(from);
            format!("Failed to finalize staged update file: {e}")
        })
    }

    #[cfg(target_os = "windows")]
    fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    #[cfg(not(target_os = "windows"))]
    fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    /// Strip `\\?\` from a canonicalized Windows local-drive path (`\\?\C:\...`).
    /// Rejects UNC (`\\?\UNC\...`) and device paths so the updater never runs from a network share.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn strip_win_drive_verbatim(raw: &str) -> Result<String, String> {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let bytes = stripped.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            Ok(stripped.to_owned())
        } else {
            Err("Install path must be a local drive path.".to_owned())
        }
    }

    /// Returns true if `child` is strictly inside `parent` using case-insensitive Windows path
    /// segment comparison (both must be normalized local-drive paths without `\\?\`).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn is_strict_win_subpath(parent: &str, child: &str) -> bool {
        let parent_parts: Vec<String> = parent
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .collect();
        let child_parts: Vec<String> = child
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .collect();
        child_parts.len() > parent_parts.len()
            && parent_parts
                .iter()
                .zip(child_parts.iter())
                .all(|(p, c)| p == c)
    }

    #[cfg(target_os = "windows")]
    mod win {
        use std::ffi::OsStr;
        use std::fs;
        use std::io;
        use std::os::windows::ffi::OsStrExt;
        use std::path::{Path, PathBuf};
        use std::ptr;

        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_CANCELLED, GetLastError, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
        };
        use windows_sys::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree,
            CoUninitialize,
        };
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_ProgramFiles, SEE_MASK_FLAG_NO_UI, SEE_MASK_NO_CONSOLE,
            SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath, ShellExecuteExW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        use super::{
            ElevatedLauncher, INSTALL_UPDATE_ARG, HELPER_EXE_NAME, STAGING_DIR_COMPONENTS,
            is_strict_win_subpath, is_symlink_or_reparse, strip_win_drive_verbatim,
        };

        pub(super) fn staging_dir() -> Result<PathBuf, String> {
            let mut dir = dirs::data_local_dir()
                .ok_or_else(|| "Failed to resolve %LOCALAPPDATA% directory.".to_owned())?;
            for part in STAGING_DIR_COMPONENTS {
                dir.push(part);
            }
            Ok(dir)
        }

        pub(super) fn current_install_dir() -> Result<PathBuf, String> {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to resolve current executable path: {e}"))?;
            let meta = fs::symlink_metadata(&exe)
                .map_err(|e| format!("Failed to inspect current executable: {e}"))?;
            if is_symlink_or_reparse(&meta) {
                return Err("Current executable must not be a symbolic link.".to_owned());
            }
            let dir = exe
                .parent()
                .ok_or_else(|| "Current executable has no parent directory.".to_owned())?;
            Ok(dir.to_path_buf())
        }

        pub(super) fn resolve_protected_install_dir() -> Result<PathBuf, String> {
            let raw_exe = std::env::current_exe()
                .map_err(|e| format!("Failed to resolve current executable path: {e}"))?;
            let raw_meta = fs::symlink_metadata(&raw_exe)
                .map_err(|e| format!("Failed to inspect current executable: {e}"))?;
            if is_symlink_or_reparse(&raw_meta) {
                return Err("Current executable must not be a symbolic link.".to_owned());
            }
            let raw_dir = raw_exe
                .parent()
                .ok_or_else(|| "Current executable has no parent directory.".to_owned())?;
            let raw_dir_meta = fs::symlink_metadata(raw_dir)
                .map_err(|e| format!("Failed to inspect install directory: {e}"))?;
            if is_symlink_or_reparse(&raw_dir_meta) || !raw_dir_meta.is_dir() {
                return Err("Install directory must not be a symbolic link.".to_owned());
            }

            let canon_dir = fs::canonicalize(raw_dir)
                .map_err(|e| format!("Failed to canonicalize install directory: {e}"))?;
            let canon_dir_str = canon_dir
                .to_str()
                .ok_or_else(|| "Install directory contains non-UTF-8 characters.".to_owned())?;
            let norm_dir = strip_win_drive_verbatim(canon_dir_str)?;

            let program_files = program_files_dir()?;
            let canon_pf = fs::canonicalize(&program_files)
                .map_err(|e| format!("Failed to canonicalize Program Files path: {e}"))?;
            let canon_pf_str = canon_pf
                .to_str()
                .ok_or_else(|| "Program Files path contains non-UTF-8 characters.".to_owned())?;
            let norm_pf = strip_win_drive_verbatim(canon_pf_str)?;

            if !is_strict_win_subpath(&norm_pf, &norm_dir) {
                return Err(
                    "In-app updates require Dingo to be installed under Program Files.".to_owned(),
                );
            }
            Ok(PathBuf::from(norm_dir))
        }

        pub(super) fn verify_protected_helper_exe(install_dir: &Path) -> Result<PathBuf, String> {
            let helper_exe = install_dir.join(HELPER_EXE_NAME);
            let meta = fs::symlink_metadata(&helper_exe).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    "Installed DingoUpdate.exe helper was not found.".to_owned()
                } else {
                    format!("Failed to inspect DingoUpdate.exe: {e}")
                }
            })?;
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err("DingoUpdate.exe must be a regular file.".to_owned());
            }
            Ok(helper_exe)
        }

        fn program_files_dir() -> Result<PathBuf, String> {
            let mut raw_ptr: *mut u16 = ptr::null_mut();
            // SAFETY: `FOLDERID_ProgramFiles` is a valid GUID; `raw_ptr` receives a task-memory
            // allocated NUL-terminated UTF-16 string freed via `CoTaskMemFree` below.
            let hr = unsafe {
                SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut raw_ptr)
            };
            if hr < 0 || raw_ptr.is_null() {
                return Err(format!(
                    "Failed to resolve Program Files folder (HRESULT 0x{:08x}).",
                    hr as u32
                ));
            }
            struct CoTaskMemGuard(*mut u16);
            impl Drop for CoTaskMemGuard {
                fn drop(&mut self) {
                    // SAFETY: pointer was allocated by `SHGetKnownFolderPath`.
                    unsafe { CoTaskMemFree(self.0.cast()) };
                }
            }
            let _guard = CoTaskMemGuard(raw_ptr);

            // SAFETY: `raw_ptr` is non-null and NUL-terminated per `SHGetKnownFolderPath` contract.
            let mut len = 0usize;
            unsafe {
                while *raw_ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_ptr, len);
                Ok(PathBuf::from(String::from_utf16_lossy(slice)))
            }
        }

        fn to_wide_nul(value: &OsStr) -> Result<Vec<u16>, String> {
            let mut wide: Vec<u16> = value.encode_wide().collect();
            if wide.contains(&0) {
                return Err("Path contains an embedded NUL character.".to_owned());
            }
            wide.push(0);
            Ok(wide)
        }

        struct ComApartmentGuard {
            should_uninit: bool,
        }

        impl ComApartmentGuard {
            fn enter() -> Result<Self, String> {
                // SAFETY: initializes COM STA on the current worker thread per ShellExecuteExW docs.
                let hr = unsafe {
                    CoInitializeEx(
                        ptr::null(),
                        (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                    )
                };
                if hr == S_OK || hr == S_FALSE {
                    Ok(Self {
                        should_uninit: true,
                    })
                } else if hr == RPC_E_CHANGED_MODE {
                    Ok(Self {
                        should_uninit: false,
                    })
                } else {
                    Err(format!(
                        "Failed to initialize COM for update launch (HRESULT 0x{:08x}).",
                        hr as u32
                    ))
                }
            }
        }

        impl Drop for ComApartmentGuard {
            fn drop(&mut self) {
                if self.should_uninit {
                    // SAFETY: balanced with a succeeding `CoInitializeEx` on this thread.
                    unsafe { CoUninitialize() };
                }
            }
        }

        pub(super) struct ShellExecuteLauncher;

        impl ElevatedLauncher for ShellExecuteLauncher {
            fn launch_install_update(
                &self,
                helper_exe: &Path,
                working_dir: &Path,
            ) -> Result<(), String> {
                let _com = ComApartmentGuard::enter()?;
                let verb = to_wide_nul(OsStr::new("runas"))?;
                let file = to_wide_nul(helper_exe.as_os_str())?;
                // Fixed literal flag only; never pass paths, URLs, or untrusted arguments.
                let params = to_wide_nul(OsStr::new(INSTALL_UPDATE_ARG))?;
                let dir = to_wide_nul(working_dir.as_os_str())?;

                // SAFETY: `SHELLEXECUTEINFOW` is a plain Win32 C struct where zeroed is valid.
                let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
                info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>())
                    .map_err(|_| "SHELLEXECUTEINFOW size overflow.".to_owned())?;
                info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NO_CONSOLE;
                info.lpVerb = verb.as_ptr();
                info.lpFile = file.as_ptr();
                info.lpParameters = params.as_ptr();
                info.lpDirectory = dir.as_ptr();
                info.nShow = SW_HIDE;

                // SAFETY: all wide pointers remain valid for the duration of `ShellExecuteExW`.
                let ok = unsafe { ShellExecuteExW(&mut info) };
                if ok == 0 {
                    // SAFETY: read immediately after failing Win32 API on the same thread.
                    let err = unsafe { GetLastError() };
                    if err == ERROR_CANCELLED {
                        return Err("Update installation was cancelled.".to_owned());
                    }
                    return Err(format!(
                        "Failed to launch elevated update helper (Win32 error {err})."
                    ));
                }
                if !info.hProcess.is_null() {
                    // Do not wait: the helper spawns Inno Setup and exits so files can be replaced.
                    // SAFETY: valid process handle returned by `ShellExecuteExW`.
                    unsafe { CloseHandle(info.hProcess) };
                }
                Ok(())
            }
        }
    }


    #[cfg(test)]
    mod tests {
        use std::collections::HashMap;
        use std::io::{Cursor, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        use ed25519_dalek::SigningKey;
        use serde_json::json;
        use uuid::Uuid;
        use zip::ZipWriter;
        use zip::write::SimpleFileOptions;

        use super::*;

        const FEED: &str = "https://updates.example.com/latest.json";
        const FEED_SIG: &str = "https://updates.example.com/latest.json.sig";
        const ZIP_URL: &str = "https://cdn.example.com/Dingo-1.6.0-windows-x86_64.zip";
        const SETUP_URL: &str = "https://cdn.example.com/Dingo-1.6.0-windows-x64-setup.exe";
        const SETUP_NAME: &str = "Dingo-1.6.0-windows-x64-setup.exe";

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!("dingo-win-upd-{}", Uuid::new_v4()));
                fs::create_dir_all(&path).unwrap();
                Self(path)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        struct KeyPair {
            secret_b64: String,
            public_b64: String,
        }

        fn keypair(seed: u8) -> KeyPair {
            let seed = [seed; 32];
            let signing = SigningKey::from_bytes(&seed);
            let verifying = signing.verifying_key();
            KeyPair {
                secret_b64: B64.encode(seed),
                public_b64: B64.encode(verifying.to_bytes()),
            }
        }

        fn test_keypair() -> KeyPair {
            keypair(0x42)
        }

        fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut writer = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                for (name, data) in entries {
                    writer.start_file(*name, opts).unwrap();
                    writer.write_all(data).unwrap();
                }
                writer.finish().unwrap();
            }
            cursor.into_inner()
        }

        #[derive(Default)]
        struct MockFetcher {
            responses: HashMap<String, Vec<u8>>,
            requested: std::sync::Mutex<Vec<String>>,
            download_calls: AtomicUsize,
        }

        impl MockFetcher {
            fn new(entries: Vec<(&str, Vec<u8>)>) -> Self {
                Self {
                    responses: entries
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v))
                        .collect(),
                    ..Self::default()
                }
            }

            fn requested(&self) -> Vec<String> {
                self.requested.lock().unwrap().clone()
            }
        }

        impl HttpFetcher for MockFetcher {
            fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
                self.requested.lock().unwrap().push(url.to_owned());
                let data = self
                    .responses
                    .get(url)
                    .ok_or_else(|| format!("unexpected GET {url}"))?;
                if data.len() as u64 > max_bytes {
                    return Err("exceeds max_bytes".to_owned());
                }
                Ok(data.clone())
            }

            fn download_to_writer(
                &self,
                url: &str,
                max_bytes: u64,
                sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
            ) -> Result<u64, String> {
                self.requested.lock().unwrap().push(url.to_owned());
                self.download_calls.fetch_add(1, Ordering::SeqCst);
                let data = self
                    .responses
                    .get(url)
                    .ok_or_else(|| format!("unexpected download {url}"))?;
                if data.len() as u64 > max_bytes {
                    return Err("exceeds max_bytes".to_owned());
                }
                for chunk in data.chunks(17) {
                    sink(chunk)?;
                }
                Ok(data.len() as u64)
            }
        }

        struct RecordingLauncher {
            launches: std::sync::Mutex<Vec<(PathBuf, PathBuf)>>,
            fail_with: Option<String>,
        }

        impl RecordingLauncher {
            fn ok() -> Self {
                Self {
                    launches: std::sync::Mutex::new(Vec::new()),
                    fail_with: None,
                }
            }
        }

        impl ElevatedLauncher for RecordingLauncher {
            fn launch_install_update(
                &self,
                helper_exe: &Path,
                working_dir: &Path,
            ) -> Result<(), String> {
                if let Some(err) = &self.fail_with {
                    return Err(err.clone());
                }
                self.launches
                    .lock()
                    .unwrap()
                    .push((helper_exe.to_path_buf(), working_dir.to_path_buf()));
                Ok(())
            }
        }

        fn write_config(install_dir: &Path, value: serde_json::Value) {
            let path = install_dir
                .join("nsh")
                .join("assets")
                .join("nsh-updater.json");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        }

        fn config_json(keys: &KeyPair, version: &str) -> serde_json::Value {
            json!({
                "id": "net.xvv.dingo",
                "version": version,
                "url": FEED,
                "publicKey": keys.public_b64,
                "source": "runtime"
            })
        }

        fn config_for(keys: &KeyPair, version: &str) -> Config {
            parse_config(config_json(keys, version).to_string().as_bytes(), false).unwrap()
        }

        /// A manifest for `version` naming `asset_url`, and its signature by `keys`.
        fn signed(keys: &KeyPair, version: &str, asset_url: &str, package: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": version,
                "platforms": {
                    "windows-x86_64": {
                        "url": asset_url,
                        "sha256": nsh_updater::sha256(package),
                        "size": package.len()
                    }
                }
            }))
            .unwrap();
            let sig = nsh_updater::sign(&keys.secret_b64, &manifest)
                .unwrap()
                .into_bytes();
            (manifest, sig)
        }

        fn feed_fetcher(manifest: &[u8], sig: &[u8], asset_url: &str, package: &[u8]) -> MockFetcher {
            MockFetcher::new(vec![
                (FEED, manifest.to_vec()),
                (FEED_SIG, sig.to_vec()),
                (asset_url, package.to_vec()),
            ])
        }

        fn staged(dir: &Path) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        #[test]
        fn load_config_requires_public_key_and_https() {
            let dir = TempDir::new();
            let keys = test_keypair();

            // Unsigned GitHub feed must be rejected for elevated Windows updates.
            write_config(
                dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "github": "example/dingo"
                }),
            );
            let err = load_config(dir.path(), false).unwrap_err();
            assert!(err.contains("publicKey"), "{err}");

            // Plain HTTP loopback rejected when allow_loopback_http=false.
            write_config(
                dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "http://127.0.0.1:8080/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            assert!(load_config(dir.path(), false).is_err());
            assert!(load_config(dir.path(), true).is_ok());

            // Valid signed HTTPS config loads.
            write_config(dir.path(), config_json(&keys, "1.5.0"));
            let cfg = load_config(dir.path(), false).unwrap();
            assert_eq!(cfg.version, "1.5.0");
            assert_eq!(cfg.signature_url().as_deref(), Some(FEED_SIG));
        }

        #[test]
        fn zip_update_is_staged_then_installed_offline() {
            let staging = TempDir::new();
            let keys = test_keypair();
            let package = make_zip(&[(SETUP_NAME, b"MZ-fake-inno-setup-payload")]);
            let (manifest, sig) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let cfg = config_for(&keys, "1.5.0");
            let fetcher = feed_fetcher(&manifest, &sig, ZIP_URL, &package);

            let verified = download_update_with(&cfg, staging.path(), &fetcher, false).unwrap();
            assert_eq!(verified.version, "1.6.0");
            assert_eq!(verified.kind, PackageKind::Zip);
            assert_eq!(verified.installer_name, SETUP_NAME);
            assert_eq!(fetcher.download_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                staged(staging.path()),
                [STAGED_MANIFEST_NAME, STAGED_SIGNATURE_NAME, STAGED_PACKAGE_NAME]
            );
            // The original signed bytes are what is staged.
            assert_eq!(fs::read(staging.path().join(STAGED_MANIFEST_NAME)).unwrap(), manifest);
            assert_eq!(fs::read(staging.path().join(STAGED_SIGNATURE_NAME)).unwrap(), sig);

            // Second download reuses the verified staged package without fetching it again.
            download_update_with(&cfg, staging.path(), &fetcher, false).unwrap();
            assert_eq!(fetcher.download_calls.load(Ordering::SeqCst), 1);

            // Install needs no fetcher at all: it verifies the staged triple and launches.
            let install_dir = TempDir::new();
            let helper_exe = install_dir.path().join("DingoUpdate.exe");
            let launcher = RecordingLauncher::ok();
            install_update_with(&cfg, staging.path(), &helper_exe, install_dir.path(), &launcher)
                .unwrap();
            let launches = launcher.launches.lock().unwrap();
            assert_eq!(launches.len(), 1);
            assert_eq!(launches[0], (helper_exe, install_dir.path().to_path_buf()));
        }

        #[test]
        fn setup_program_package_is_staged_installed_and_checked() {
            let staging = TempDir::new();
            let keys = test_keypair();
            let package = b"MZ-fake-inno-setup-payload".to_vec();
            let (manifest, sig) = signed(&keys, "1.6.0", SETUP_URL, &package);
            let cfg = config_for(&keys, "1.5.0");
            let fetcher = feed_fetcher(&manifest, &sig, SETUP_URL, &package);

            let verified = download_update_with(&cfg, staging.path(), &fetcher, false).unwrap();
            assert_eq!(verified.kind, PackageKind::Setup);
            assert_eq!(fs::read(staging.path().join(STAGED_PACKAGE_NAME)).unwrap(), package);

            let work = TempDir::new();
            let copy = work.path().join(STAGED_PACKAGE_NAME);
            fs::copy(staging.path().join(STAGED_PACKAGE_NAME), &copy).unwrap();
            let installer = install_package(&copy, &verified, work.path()).unwrap();
            assert_eq!(installer, work.path().join(SETUP_NAME));
            assert_eq!(fs::read(&installer).unwrap(), package);
            assert!(!copy.exists());

            let install_dir = TempDir::new();
            let launcher = RecordingLauncher::ok();
            install_update_with(
                &cfg,
                staging.path(),
                &install_dir.path().join("DingoUpdate.exe"),
                install_dir.path(),
                &launcher,
            )
            .unwrap();
            assert_eq!(launcher.launches.lock().unwrap().len(), 1);

            // A setup program must be named for its own version, and must be a program.
            let wrong_name = "https://cdn.example.com/Dingo-1.7.0-windows-x64-setup.exe";
            let (m, s) = signed(&keys, "1.6.0", wrong_name, &package);
            let err = verify_signed_bundle(&cfg, &m, &s, false).unwrap_err();
            assert!(err.contains(SETUP_NAME), "{err}");
            let not_a_program = b"PK\x03\x04 an archive, not a setup".to_vec();
            let (m, s) = signed(&keys, "1.6.0", SETUP_URL, &not_a_program);
            let staging2 = TempDir::new();
            let f = feed_fetcher(&m, &s, SETUP_URL, &not_a_program);
            assert!(download_update_with(&cfg, staging2.path(), &f, false).is_err());
            assert!(staged(staging2.path()).is_empty());
        }

        #[test]
        fn a_configured_servers_feed_replaces_the_packaged_one_and_nothing_else() {
            let keys = test_keypair();
            let cfg = config_for(&keys, "1.5.0");
            let feed = "https://dingo.example.com/v1/updates/latest.json";
            let proxied = config_with_feed(&cfg, Some(feed)).unwrap();
            assert_eq!(proxied.manifest_url(), feed);
            assert_eq!(
                proxied.signature_url().as_deref(),
                Some("https://dingo.example.com/v1/updates/latest.json.sig")
            );
            // Same key, id, version: the packaged configuration still decides what is trusted.
            assert_eq!(proxied.public_key, cfg.public_key);
            assert_eq!(proxied.version, cfg.version);
            assert_eq!(config_with_feed(&cfg, None).unwrap().manifest_url(), FEED);
            assert!(config_with_feed(&cfg, Some("http://example.com/latest.json")).is_err());
            assert!(config_with_feed(&cfg, Some("https://u:p@example.com/latest.json")).is_err());
            assert!(config_with_feed(&cfg, Some("file:///C:/latest.json")).is_err());

            // The feed is fetched from the server; the package from the URL the signed manifest
            // names (the transport maps that to the server; here the mock stands for it).
            let package = make_zip(&[(SETUP_NAME, b"MZ")]);
            let (manifest, sig) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let fetcher = MockFetcher::new(vec![
                (feed, manifest),
                ("https://dingo.example.com/v1/updates/latest.json.sig", sig),
                (ZIP_URL, package),
            ]);
            let staging = TempDir::new();
            download_update_with(&proxied, staging.path(), &fetcher, true).unwrap();
            assert_eq!(
                fetcher.requested(),
                [
                    feed,
                    "https://dingo.example.com/v1/updates/latest.json.sig",
                    ZIP_URL
                ]
            );
        }

        #[test]
        fn a_manifest_signed_by_another_key_or_failing_in_any_way_stages_nothing() {
            let staging = TempDir::new();
            let keys = test_keypair();
            let cfg = config_for(&keys, "1.5.0");
            let package = make_zip(&[(SETUP_NAME, b"payload")]);

            // 1. Bad signature, and a signature by another key.
            let (manifest, _) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let bad = B64.encode([0u8; 64]).into_bytes();
            let f = feed_fetcher(&manifest, &bad, ZIP_URL, &package);
            assert!(download_update_with(&cfg, staging.path(), &f, false).is_err());
            let other = keypair(0x07);
            let (m_other, s_other) = signed(&other, "1.6.0", ZIP_URL, &package);
            let f = feed_fetcher(&m_other, &s_other, ZIP_URL, &package);
            let err = download_update_with(&cfg, staging.path(), &f, false).unwrap_err();
            assert!(err.contains("verification failed"), "{err}");

            // 2. Same or older version.
            let (m, s) = signed(&keys, "1.5.0", ZIP_URL, &package);
            let err = verify_signed_bundle(&cfg, &m, &s, false).unwrap_err();
            assert!(err.contains("No newer"), "{err}");

            // 3. Wrong platform only.
            let mac = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": { "macos-aarch64": { "url": ZIP_URL, "sha256": nsh_updater::sha256(&package) } }
            }))
            .unwrap();
            let mac_sig = nsh_updater::sign(&keys.secret_b64, &mac).unwrap().into_bytes();
            assert!(verify_signed_bundle(&cfg, &mac, &mac_sig, false).is_err());

            // 4. Package hash mismatch leaves no package and no feed behind.
            let (m, s) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let f = feed_fetcher(&m, &s, ZIP_URL, b"tampered-bytes");
            assert!(download_update_with(&cfg, staging.path(), &f, false).is_err());
            assert!(staged(staging.path()).is_empty(), "{:?}", staged(staging.path()));

            // 5. Missing SHA-256, an asset that is neither a zip nor the setup program, and a
            //    URL that is not HTTPS.
            let no_sha = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": { "windows-x86_64": { "url": ZIP_URL } }
            }))
            .unwrap();
            let s = nsh_updater::sign(&keys.secret_b64, &no_sha).unwrap().into_bytes();
            assert!(verify_signed_bundle(&cfg, &no_sha, &s, false).is_err());
            for url in [
                "https://cdn.example.com/setup.exe",
                "https://cdn.example.com/app.msi",
                "https://cdn.example.com/Dingo-1.6.0-windows-x64-setup.exe.zip.exe",
            ] {
                let (m, s) = signed(&keys, "1.6.0", url, &package);
                assert!(verify_signed_bundle(&cfg, &m, &s, false).is_err(), "{url}");
            }
            let (m, s) = signed(&keys, "1.6.0", "http://cdn.example.com/a.zip", &package);
            assert!(verify_signed_bundle(&cfg, &m, &s, false).is_err());
        }

        #[test]
        fn rejects_invalid_zip_contents_and_extracts_valid_installer() {
            let dir = TempDir::new();
            let expected = "Dingo-2.0.0-windows-x64-setup.exe";

            // Empty zip.
            let empty_path = dir.path().join("empty.zip");
            fs::write(&empty_path, make_zip(&[])).unwrap();
            assert!(verify_zip_archive(&empty_path, expected).is_err());

            // Extra file in zip.
            let extra_path = dir.path().join("extra.zip");
            fs::write(
                &extra_path,
                make_zip(&[(expected, b"ok"), ("README.txt", b"extra")]),
            )
            .unwrap();
            assert!(verify_zip_archive(&extra_path, expected).is_err());

            // Wrong filename / subdirectory.
            let sub_path = dir.path().join("sub.zip");
            fs::write(
                &sub_path,
                make_zip(&[("nested/Dingo-2.0.0-windows-x64-setup.exe", b"ok")]),
            )
            .unwrap();
            assert!(verify_zip_archive(&sub_path, expected).is_err());

            // Path traversal.
            let trav_path = dir.path().join("trav.zip");
            fs::write(&trav_path, make_zip(&[("../evil.exe", b"ok")])).unwrap();
            assert!(verify_zip_archive(&trav_path, expected).is_err());

            // Valid single-entry zip extracts cleanly.
            let valid_path = dir.path().join("valid.zip");
            fs::write(&valid_path, make_zip(&[(expected, b"MZ-installer")])).unwrap();
            assert_eq!(verify_zip_archive(&valid_path, expected).unwrap(), 12);

            let out_dir = TempDir::new();
            let extracted =
                verify_and_extract_installer(&valid_path, expected, out_dir.path()).unwrap();
            assert_eq!(extracted, out_dir.path().join(expected));
            assert_eq!(fs::read(&extracted).unwrap(), b"MZ-installer");
        }

        #[test]
        fn install_rejects_missing_tampered_or_foreign_staged_files_without_launching() {
            let install_dir = TempDir::new();
            let staging = TempDir::new();
            let keys = test_keypair();
            let package = make_zip(&[(SETUP_NAME, b"good")]);
            let (manifest, sig) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let cfg = config_for(&keys, "1.5.0");
            let launcher = RecordingLauncher::ok();
            let helper_exe = install_dir.path().join("DingoUpdate.exe");
            let install = || {
                install_update_with(&cfg, staging.path(), &helper_exe, install_dir.path(), &launcher)
            };

            // Nothing staged.
            assert!(install().is_err());
            // A package without the signed feed that names it.
            fs::write(staging.path().join(STAGED_PACKAGE_NAME), &package).unwrap();
            assert!(install().is_err());
            // The feed, but a tampered package.
            fs::write(staging.path().join(STAGED_MANIFEST_NAME), &manifest).unwrap();
            fs::write(staging.path().join(STAGED_SIGNATURE_NAME), &sig).unwrap();
            fs::write(staging.path().join(STAGED_PACKAGE_NAME), b"evil").unwrap();
            assert!(install().is_err());
            // A feed signed by someone else.
            let (m, s) = signed(&keypair(9), "1.6.0", ZIP_URL, &package);
            fs::write(staging.path().join(STAGED_PACKAGE_NAME), &package).unwrap();
            fs::write(staging.path().join(STAGED_MANIFEST_NAME), &m).unwrap();
            fs::write(staging.path().join(STAGED_SIGNATURE_NAME), &s).unwrap();
            assert!(install().is_err());
            assert!(launcher.launches.lock().unwrap().is_empty());

            // The genuine triple installs; a helper that is not DingoUpdate.exe does not.
            fs::write(staging.path().join(STAGED_MANIFEST_NAME), &manifest).unwrap();
            fs::write(staging.path().join(STAGED_SIGNATURE_NAME), &sig).unwrap();
            assert!(
                install_update_with(
                    &cfg,
                    staging.path(),
                    &install_dir.path().join("Other.exe"),
                    install_dir.path(),
                    &launcher
                )
                .is_err()
            );
            install().unwrap();
            assert_eq!(launcher.launches.lock().unwrap().len(), 1);
        }

        #[test]
        fn a_new_download_replaces_a_stale_one_and_clears_leftovers() {
            let staging = TempDir::new();
            let keys = test_keypair();
            let cfg = config_for(&keys, "1.5.0");

            let old = make_zip(&[("Dingo-1.6.0-windows-x64-setup.exe", b"old")]);
            let (m1, s1) = signed(&keys, "1.6.0", ZIP_URL, &old);
            let f1 = feed_fetcher(&m1, &s1, ZIP_URL, &old);
            download_update_with(&cfg, staging.path(), &f1, false).unwrap();

            // Leftovers of earlier runs: a half download, a legacy archive, an interrupted write.
            fs::write(staging.path().join("update.pkg.part"), b"half").unwrap();
            fs::write(staging.path().join("update.zip"), b"legacy").unwrap();
            fs::write(staging.path().join("latest.json.tmp"), b"torn").unwrap();

            let newer_url = "https://cdn.example.com/Dingo-1.7.0-windows-x86_64.zip";
            let new = make_zip(&[("Dingo-1.7.0-windows-x64-setup.exe", b"new")]);
            let (m2, s2) = signed(&keys, "1.7.0", newer_url, &new);
            let f2 = feed_fetcher(&m2, &s2, newer_url, &new);
            let verified = download_update_with(&cfg, staging.path(), &f2, false).unwrap();
            assert_eq!(verified.version, "1.7.0");
            assert_eq!(
                staged(staging.path()),
                [STAGED_MANIFEST_NAME, STAGED_SIGNATURE_NAME, STAGED_PACKAGE_NAME]
            );
            assert_eq!(fs::read(staging.path().join(STAGED_MANIFEST_NAME)).unwrap(), m2);

            clear_staging(staging.path()).unwrap();
            assert!(staged(staging.path()).is_empty());
        }

        #[test]
        fn the_transport_is_bounded_and_in_order() {
            let fetch: &Fetch = &|url, _from, sink| match url {
                "https://t/ok" => {
                    sink(0, b"abc", Some(6))?;
                    sink(3, b"def", Some(6))
                }
                "https://t/restart" => {
                    sink(0, b"abc", None)?;
                    sink(0, b"abc", None)
                }
                "https://t/big" => sink(0, &[0u8; 64], Some(1 << 40)),
                "https://t/endless" => {
                    for i in 0..100u64 {
                        sink(i * 64, &[0u8; 64], None)?;
                    }
                    Ok(())
                }
                _ => Err("404".to_owned()),
            };
            let t = TransportFetcher { fetch };
            assert_eq!(t.get_bytes("https://t/ok", 100).unwrap(), b"abcdef");
            assert!(t.get_bytes("https://t/restart", 100).is_err());
            assert!(t.get_bytes("https://t/big", 100).is_err());
            assert!(t.get_bytes("https://t/endless", 1000).is_err());
            assert_eq!(t.get_bytes("https://t/missing", 100).unwrap_err(), "404");
        }

        #[test]
        fn windows_path_helpers_enforce_local_drive_subpath() {
            assert_eq!(
                strip_win_drive_verbatim(r"\\?\C:\Program Files\Dingo").unwrap(),
                r"C:\Program Files\Dingo"
            );
            assert!(strip_win_drive_verbatim(r"\\?\UNC\server\share\Dingo").is_err());
            assert!(strip_win_drive_verbatim(r"\\server\share\Dingo").is_err());

            assert!(is_strict_win_subpath(
                r"C:\Program Files",
                r"c:\program files\Dingo"
            ));
            assert!(!is_strict_win_subpath(
                r"C:\Program Files",
                r"C:\Program Files"
            ));
            assert!(!is_strict_win_subpath(
                r"C:\Program Files",
                r"C:\Program Files (x86)\Dingo"
            ));
            assert!(!is_strict_win_subpath(
                r"C:\Program Files",
                r"C:\Program FilesEvil\Dingo"
            ));
        }

        #[test]
        fn request_json_contract() {
            let parsed: serde_json::Value =
                serde_json::from_str(&super::super::format_result(Ok(()))).unwrap();
            assert_eq!(parsed, json!({ "ok": true }));

            let parsed: serde_json::Value =
                serde_json::from_str(&super::super::format_result(Err("boom".into()))).unwrap();
            assert_eq!(parsed, json!({ "ok": false, "error": "boom" }));

            assert_eq!(UpdateAction::parse("download"), Ok(UpdateAction::Download));
            assert_eq!(UpdateAction::parse("install"), Ok(UpdateAction::Install));
            assert_eq!(UpdateAction::parse("cleanup"), Ok(UpdateAction::Cleanup));
            assert_eq!(UpdateAction::Download.as_str(), "download");
            assert_eq!(UpdateAction::Install.as_str(), "install");
            assert_eq!(UpdateAction::Cleanup.as_str(), "cleanup");
            assert_eq!(
                UpdateAction::parse("bogus").unwrap_err(),
                "Unsupported Windows update action; expected \"download\", \"install\" or \"cleanup\"."
            );

            #[cfg(not(target_os = "windows"))]
            {
                let fetch: &Fetch = &|_, _, _| Err("no network in this test".to_owned());
                let source = Source {
                    feed: Ok(None),
                    fetch,
                };
                let typed = super::super::handle(UpdateAction::Download, &source);
                assert_eq!(
                    typed,
                    super::super::UpdateResponse::err(
                        "Windows updates are only supported on Windows."
                    )
                );
                let parsed: serde_json::Value =
                    serde_json::from_str(&super::super::request("download", &source)).unwrap();
                assert_eq!(parsed["ok"], false);
                assert_eq!(
                    parsed["error"].as_str(),
                    Some("Windows updates are only supported on Windows.")
                );
            }
        }

        #[test]
        fn validates_urls_and_installer_names() {
            assert!(validate_update_url("https://updates.example.com/a.zip", false).is_ok());
            assert!(validate_update_url("http://updates.example.com/a.zip", false).is_err());
            assert!(validate_update_url("http://updates.example.com/a.zip", true).is_err());
            assert!(validate_update_url("http://127.0.0.1:8080/a.zip", false).is_err());
            assert!(validate_update_url("http://127.0.0.1:8080/a.zip", true).is_ok());
            assert!(validate_update_url("https://user:pass@updates.example.com/a.zip", false).is_err());
            assert!(validate_update_url("file:///C:/Windows/System32/cmd.exe", false).is_err());

            assert_eq!(
                expected_installer_name("1.6.0-beta.1+42").unwrap(),
                "Dingo-1.6.0-beta.1+42-windows-x64-setup.exe"
            );
            for bad in ["", "1.0/../2.0", "1.0/2.0", r"1.0\2.0", "1.0:2.0", "1.0 2.0"] {
                assert!(expected_installer_name(bad).is_err(), "bad={bad:?}");
            }
        }

        #[cfg(unix)]
        #[test]
        fn rejects_symlinked_config_and_staged_files() {
            let dir = TempDir::new();
            let keys = test_keypair();
            let target = dir.path().join("real.json");
            fs::write(
                &target,
                serde_json::to_vec(&config_json(&keys, "1.5.0")).unwrap(),
            )
            .unwrap();
            let assets = dir.path().join("nsh").join("assets");
            fs::create_dir_all(&assets).unwrap();
            std::os::unix::fs::symlink(&target, assets.join("nsh-updater.json")).unwrap();
            assert!(load_config(dir.path(), false).is_err());

            // A staged file that is a link is not read, whatever it points at.
            let staging = TempDir::new();
            let package = make_zip(&[(SETUP_NAME, b"good")]);
            let (manifest, sig) = signed(&keys, "1.6.0", ZIP_URL, &package);
            let real = TempDir::new();
            fs::write(real.path().join("m"), &manifest).unwrap();
            std::os::unix::fs::symlink(real.path().join("m"), staging.path().join(STAGED_MANIFEST_NAME))
                .unwrap();
            fs::write(staging.path().join(STAGED_SIGNATURE_NAME), &sig).unwrap();
            fs::write(staging.path().join(STAGED_PACKAGE_NAME), &package).unwrap();
            let cfg = config_for(&keys, "1.5.0");
            let launcher = RecordingLauncher::ok();
            let dir = TempDir::new();
            assert!(
                install_update_with(
                    &cfg,
                    staging.path(),
                    &dir.path().join("DingoUpdate.exe"),
                    dir.path(),
                    &launcher
                )
                .is_err()
            );
            // Clearing removes the link, never its target.
            clear_staging(staging.path()).unwrap();
            assert!(real.path().join("m").exists());
            assert!(staged(staging.path()).is_empty());
        }
    }
}
