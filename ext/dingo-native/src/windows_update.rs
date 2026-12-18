//! Windows app update download and elevated install handoff.
//!
//! On Windows, `Dingo.exe` (standard user) and `DingoService.exe` (SCM service) live side by side
//! under protected `Program Files\Dingo` and must be updated together via the Inno Setup
//! installer rather than an ordinary in-place NSH file swap.
//!
//! Security model:
//! - Reads `nsh/assets/nsh-updater.json` adjacent to the running executable and requires a pinned
//!   Ed25519 `publicKey` (unsigned feeds are rejected).
//! - Downloads `latest.json` and `latest.json.sig` over HTTPS (following bounded HTTPS-only
//!   redirects without downgrades or credentials) and verifies them with `nsh-updater` 0.10.0
//!   against platform `windows-x86_64` and a strictly newer semver version.
//! - Downloads the `.zip` archive into `%LOCALAPPDATA%\Dingo\updates\update.zip` (never extracted
//!   in the user-writable directory), verifying its SHA-256 and size via `nsh_updater::Download`
//!   and verifying it contains only the single file `Dingo-<version>-windows-x64-setup.exe`.
//! - On explicit `"install"` click, re-checks the signed manifest and staged archive, confirms
//!   the running executable resides in a non-reparse-point subdirectory of `Program Files` with a
//!   non-reparse-point sibling `DingoUpdate.exe`, and invokes `ShellExecuteExW` with verb
//!   `"runas"` and the fixed literal argument `"--install-update"` (no arbitrary paths, URLs, or
//!   unattended elevation).
//! - The elevated `DingoUpdate.exe --install-update` runs as an elevated administrator (not
//!   `SYSTEM`), performs its own authoritative manifest + signature + SHA-256 verification,
//!   copies/downloads the archive into an admin-only ACL directory under `%ProgramData%`, extracts
//!   `Dingo-<version>-windows-x64-setup.exe` there, launches it, and exits immediately so Inno
//!   Setup can replace both binaries without a reboot.

use serde::Serialize;

#[derive(Serialize)]
struct UpdateResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn format_result(result: Result<(), String>) -> String {
    let response = match result {
        Ok(()) => UpdateResponse {
            ok: true,
            error: None,
        },
        Err(message) => UpdateResponse {
            ok: false,
            error: Some(message),
        },
    };
    serde_json::to_string(&response)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"Failed to serialize update response."}"#.into())
}

/// Handle a synchronous Windows update request (`"download"` or `"install"`).
///
/// Intended to be invoked on a blocking worker thread from `Dingo.windowsUpdate(action)`.
/// Returns a JSON object string `{"ok":true}` or `{"ok":false,"error":"..."}`.
pub fn request(action: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        format_result(imp::handle_request(action))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = action;
        format_result(Err(
            "Windows updates are only supported on Windows.".to_owned()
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
    VerifiedUpdate, expected_installer_name, verify_and_extract_installer,
    verify_archive_hash_and_size, verify_zip_archive,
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
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "windows")]
    use std::sync::{Mutex, TryLockError};
    #[cfg(not(target_os = "windows"))]
    use std::sync::Mutex;
    use std::time::Duration;

    use nsh_updater::{Config, Download};
    use ureq::Agent;
    use ureq::tls::{RootCerts, TlsConfig};
    use url::{Host, Url};
    use zip::{CompressionMethod, ZipArchive};

    pub const TARGET_PLATFORM: &str = "windows-x86_64";
    const HELPER_EXE_NAME: &str = "DingoUpdate.exe";
    #[cfg(target_os = "windows")]
    const INSTALL_UPDATE_ARG: &str = "--install-update";
    #[cfg(target_os = "windows")]
    const STAGING_DIR_COMPONENTS: &[&str] = &["Dingo", "updates"];
    const STAGED_ARCHIVE_NAME: &str = "update.zip";
    const STAGED_PART_NAME: &str = "update.zip.part";
    const CONFIG_REL_COMPONENTS: &[&str] = &["nsh", "assets", "nsh-updater.json"];

    const MAX_CONFIG_BYTES: u64 = 64 * 1024;
    const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
    const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
    const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_VERSION_LEN: usize = 128;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const METADATA_TIMEOUT: Duration = Duration::from_secs(20);
    const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
    const MAX_REDIRECTS: u32 = 5;
    const COPY_BUF_SIZE: usize = 64 * 1024;

    #[cfg(target_os = "windows")]
    static UPDATE_LOCK: Mutex<()> = Mutex::new(());

    /// Verified release metadata produced from a signed `latest.json` manifest.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VerifiedUpdate {
        pub version: String,
        pub url: String,
        pub sha256: String,
        pub size: Option<u64>,
        pub installer_name: String,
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

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    struct UreqFetcher {
        metadata_agent: Agent,
        download_agent: Agent,
        allow_loopback_http: bool,
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    impl UreqFetcher {
        fn new(user_agent: &str, allow_loopback_http: bool) -> Self {
            Self {
                metadata_agent: build_agent(user_agent, METADATA_TIMEOUT),
                download_agent: build_agent(user_agent, DOWNLOAD_TIMEOUT),
                allow_loopback_http,
            }
        }

        fn open_following_redirects(
            &self,
            agent: &Agent,
            initial_url: &str,
        ) -> Result<ureq::http::Response<ureq::Body>, String> {
            let mut current = validate_update_url(initial_url, self.allow_loopback_http)?;
            for _ in 0..=MAX_REDIRECTS {
                let response = agent
                    .get(current.as_str())
                    .call()
                    .map_err(|e| format!("Network request failed: {e}"))?;
                let status = response.status().as_u16();
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| format!("Redirect (HTTP {status}) missing Location header."))?;
                    let next = current
                        .join(location)
                        .map_err(|e| format!("Invalid redirect URL: {e}"))?;
                    // Never allow HTTPS -> HTTP downgrade or embedded credentials across redirects.
                    let next_allow_http = self.allow_loopback_http && current.scheme() == "http";
                    current = validate_update_url(next.as_str(), next_allow_http)?;
                    continue;
                }
                if !(200..300).contains(&status) {
                    return Err(format!("Update server returned HTTP {status}."));
                }
                return Ok(response);
            }
            Err("Update server redirected too many times.".to_owned())
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn build_agent(user_agent: &str, global_timeout: Duration) -> Agent {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(global_timeout))
            .user_agent(user_agent)
            .build();
        Agent::new_with_config(config)
    }

    impl HttpFetcher for UreqFetcher {
        fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
            let response = self.open_following_redirects(&self.metadata_agent, url)?;
            check_content_length(&response, max_bytes)?;
            let mut reader = response.into_body().into_reader();
            let mut out = Vec::new();
            read_bounded(&mut reader, max_bytes, |chunk| {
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
            let response = self.open_following_redirects(&self.download_agent, url)?;
            check_content_length(&response, max_bytes)?;
            let mut reader = response.into_body().into_reader();
            read_bounded(&mut reader, max_bytes, sink)
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn check_content_length(
        response: &ureq::http::Response<ureq::Body>,
        max_bytes: u64,
    ) -> Result<(), String> {
        if let Some(len) = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            && len > max_bytes
        {
            return Err(format!(
                "Update response exceeds maximum allowed size ({max_bytes} bytes)."
            ));
        }
        Ok(())
    }

    fn read_bounded<R: Read>(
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

    #[cfg(target_os = "windows")]
    pub(super) fn handle_request(action: &str) -> Result<(), String> {
        let _guard = match UPDATE_LOCK.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err("Another update operation is already in progress.".to_owned());
            }
        };

        let staging_dir = win::staging_dir()?;
        match action {
            "download" => {
                let install_dir = win::current_install_dir()?;
                let config = load_config(&install_dir, false)?;
                let ua = format_user_agent(&config.version);
                let fetcher = UreqFetcher::new(&ua, false);
                download_update_with(&config, &staging_dir, &fetcher).map(|_| ())
            }
            "install" => {
                let install_dir = win::resolve_protected_install_dir()?;
                let helper_exe = win::verify_protected_helper_exe(&install_dir)?;
                let config = load_config(&install_dir, false)?;
                let ua = format_user_agent(&config.version);
                let fetcher = UreqFetcher::new(&ua, false);
                let launcher = win::ShellExecuteLauncher;
                install_update_with(&config, &staging_dir, &helper_exe, &install_dir, &fetcher, &launcher)
            }
            _ => Err(
                "Unsupported Windows update action; expected \"download\" or \"install\"."
                    .to_owned(),
            ),
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn format_user_agent(version: &str) -> String {
        let trimmed = version.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_VERSION_LEN
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            "Dingo/updater".to_owned()
        } else {
            format!("Dingo/{trimmed}")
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

    /// Return the exact expected installer entry name inside the `.zip` archive:
    /// `Dingo-<version>-windows-x64-setup.exe`.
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

        let config =
            Config::parse(&bytes).map_err(|e| format!("Invalid update configuration: {e}"))?;
        if !config.has_source() {
            return Err("Update configuration does not specify a release source.".to_owned());
        }
        if config.public_key.is_none() || config.signature_url().is_none() {
            return Err(
                "Update configuration must include a pinned publicKey for signed updates."
                    .to_owned(),
            );
        }
        let manifest_url = config.manifest_url();
        validate_update_url(&manifest_url, allow_loopback_http)?;
        if let Some(sig_url) = config.signature_url() {
            validate_update_url(&sig_url, allow_loopback_http)?;
        }
        Ok(config)
    }

    pub(crate) fn fetch_and_verify_manifest(
        config: &Config,
        fetcher: &dyn HttpFetcher,
        allow_loopback_http: bool,
    ) -> Result<VerifiedUpdate, String> {
        if !config.has_source() {
            return Err("Update configuration does not specify a release source.".to_owned());
        }
        let sig_url = config
            .signature_url()
            .filter(|_| config.public_key.is_some())
            .ok_or_else(|| {
                "Update configuration must include a pinned publicKey for signed updates."
                    .to_owned()
            })?;
        let manifest_url = config.manifest_url();
        validate_update_url(&manifest_url, allow_loopback_http)?;
        validate_update_url(&sig_url, allow_loopback_http)?;

        let manifest_bytes = fetcher.get_bytes(&manifest_url, MAX_MANIFEST_BYTES)?;
        let sig_bytes = fetcher.get_bytes(&sig_url, MAX_SIGNATURE_BYTES)?;

        let available = config
            .check(&manifest_bytes, Some(&sig_bytes), TARGET_PLATFORM)
            .map_err(|e| format!("Update verification failed: {e}"))?
            .ok_or_else(|| "No newer Windows update is available.".to_owned())?;

        let raw_sha = available
            .sha256
            .as_deref()
            .ok_or_else(|| "Update manifest is missing the archive SHA-256 hash.".to_owned())?;
        if !is_valid_sha256_hex(raw_sha) {
            return Err("Update manifest contains an invalid SHA-256 hash.".to_owned());
        }
        if let Some(size) = available.size
            && (size == 0 || size > MAX_ARCHIVE_BYTES)
        {
            return Err(format!("Update archive size ({size} bytes) is out of bounds."));
        }

        let parsed_asset_url = validate_update_url(&available.url, allow_loopback_http)?;
        if !parsed_asset_url
            .path()
            .to_ascii_lowercase()
            .ends_with(".zip")
        {
            return Err("Windows update asset must be a .zip archive.".to_owned());
        }

        let installer_name = expected_installer_name(&available.version)?;
        Ok(VerifiedUpdate {
            version: available.version,
            url: available.url,
            sha256: raw_sha.to_ascii_lowercase(),
            size: available.size,
            installer_name,
        })
    }

    pub(crate) fn download_update_with(
        config: &Config,
        staging_dir: &Path,
        fetcher: &dyn HttpFetcher,
    ) -> Result<VerifiedUpdate, String> {
        let allow_loopback = cfg!(test);
        let update = fetch_and_verify_manifest(config, fetcher, allow_loopback)?;

        fs::create_dir_all(staging_dir)
            .map_err(|e| format!("Failed to create update staging directory: {e}"))?;
        let dir_meta = fs::symlink_metadata(staging_dir)
            .map_err(|e| format!("Failed to inspect update staging directory: {e}"))?;
        if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
            return Err("Update staging directory is invalid.".to_owned());
        }

        let archive_path = staging_dir.join(STAGED_ARCHIVE_NAME);
        if verify_staged_archive(&archive_path, &update).is_ok() {
            return Ok(update);
        }

        let part_path = staging_dir.join(STAGED_PART_NAME);
        remove_if_exists(&part_path)?;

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
            fetcher.download_to_writer(&update.url, max_bytes, &mut |chunk| {
                verifier
                    .update(chunk)
                    .map_err(|e| format!("Update download verification failed: {e}"))?;
                part_file
                    .write_all(chunk)
                    .map_err(|e| format!("Failed writing update archive: {e}"))
            })?;
            part_file
                .flush()
                .map_err(|e| format!("Failed flushing update archive: {e}"))?;
            part_file
                .sync_all()
                .map_err(|e| format!("Failed syncing update archive: {e}"))?;
            verifier
                .finish()
                .map_err(|e| format!("Update archive hash verification failed: {e}"))?;
            Ok(())
        })();

        drop(part_file);

        if let Err(err) = download_result {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }

        if let Err(err) = verify_zip_archive(&part_path, &update.installer_name) {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }

        replace_file(&part_path, &archive_path)?;
        Ok(update)
    }

    pub(crate) fn install_update_with(
        config: &Config,
        staging_dir: &Path,
        helper_exe: &Path,
        working_dir: &Path,
        fetcher: &dyn HttpFetcher,
        launcher: &dyn ElevatedLauncher,
    ) -> Result<(), String> {
        let allow_loopback = cfg!(test);
        // Explicit click recheck: verify fresh signed manifest before prompting UAC.
        let update = fetch_and_verify_manifest(config, fetcher, allow_loopback)?;

        let archive_path = staging_dir.join(STAGED_ARCHIVE_NAME);
        if verify_staged_archive(&archive_path, &update).is_err() {
            return Err(
                "Downloaded update is missing or does not match the latest signed release. Download the update again."
                    .to_owned(),
            );
        }

        if helper_exe.file_name().and_then(|n| n.to_str()) != Some(HELPER_EXE_NAME) {
            return Err("Invalid elevated helper executable name.".to_owned());
        }

        launcher.launch_install_update(helper_exe, working_dir)
    }

    fn verify_staged_archive(archive_path: &Path, update: &VerifiedUpdate) -> Result<(), String> {
        verify_archive_hash_and_size(archive_path, &update.sha256, update.size)?;
        verify_zip_archive(archive_path, &update.installer_name)?;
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
            .map_err(|e| format!("Failed to inspect staged update archive: {e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("Staged update archive is not a regular file.".to_owned());
        }
        if meta.len() == 0 || meta.len() > MAX_ARCHIVE_BYTES {
            return Err("Staged update archive size is out of bounds.".to_owned());
        }
        let mut file =
            File::open(path).map_err(|e| format!("Failed to open staged update archive: {e}"))?;
        let mut verifier = Download::new(expected_sha256, expected_size);
        let max_bytes = expected_size.map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
        let total = read_bounded(&mut file, max_bytes, |chunk| {
            verifier
                .update(chunk)
                .map(|_| ())
                .map_err(|e| format!("Staged archive verification failed: {e}"))
        })?;
        verifier
            .finish()
            .map_err(|e| format!("Staged archive hash mismatch: {e}"))?;
        Ok(total)
    }

    /// Verify that `archive_path` is a valid `.zip` containing strictly one regular file named
    /// `expected_installer`, and decompress-check its stream (CRC32 + exact size) in memory
    /// without writing the installer to disk.
    pub fn verify_zip_archive(archive_path: &Path, expected_installer: &str) -> Result<u64, String> {
        inspect_single_entry_zip(archive_path, expected_installer, |_, _| Ok(()))
    }

    /// Verify `archive_path` and extract its sole `expected_installer` entry into `dest_dir`.
    ///
    /// Callers running elevated MUST pass a freshly created admin-only `dest_dir` (e.g. under
    /// `%ProgramData%\Dingo\updates\`) and MUST have already verified `archive_path`'s SHA-256
    /// after copying it into that protected directory.
    #[allow(dead_code)]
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
            format!("Failed to finalize staged update archive: {e}")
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

        fn test_keypair() -> KeyPair {
            let seed = [0x42u8; 32];
            let signing = SigningKey::from_bytes(&seed);
            let verifying = signing.verifying_key();
            KeyPair {
                secret_b64: B64.encode(seed),
                public_b64: B64.encode(verifying.to_bytes()),
            }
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

        struct MockFetcher {
            responses: HashMap<String, Vec<u8>>,
            get_calls: AtomicUsize,
            download_calls: AtomicUsize,
        }

        impl MockFetcher {
            fn new(entries: Vec<(&str, Vec<u8>)>) -> Self {
                Self {
                    responses: entries
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v))
                        .collect(),
                    get_calls: AtomicUsize::new(0),
                    download_calls: AtomicUsize::new(0),
                }
            }
        }

        impl HttpFetcher for MockFetcher {
            fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
                self.get_calls.fetch_add(1, Ordering::SeqCst);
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
            launches: Mutex<Vec<(PathBuf, PathBuf)>>,
            fail_with: Option<String>,
        }

        impl RecordingLauncher {
            fn ok() -> Self {
                Self {
                    launches: Mutex::new(Vec::new()),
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
            write_config(
                dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            let cfg = load_config(dir.path(), false).unwrap();
            assert_eq!(cfg.version, "1.5.0");
            assert_eq!(
                cfg.signature_url().as_deref(),
                Some("https://updates.example.com/latest.json.sig")
            );
        }

        #[test]
        fn download_and_install_happy_path_and_idempotency() {
            let install_dir = TempDir::new();
            let staging_dir = TempDir::new();
            let keys = test_keypair();

            let installer_bytes = b"MZ-fake-inno-setup-payload";
            let zip_bytes = make_zip(&[("Dingo-1.6.0-windows-x64-setup.exe", installer_bytes)]);
            let zip_sha = nsh_updater::sha256(&zip_bytes);

            let manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": {
                    "windows-x86_64": {
                        "url": "https://cdn.example.com/Dingo-1.6.0-windows-x64-setup.zip?token=abc",
                        "sha256": zip_sha,
                        "size": zip_bytes.len()
                    }
                }
            }))
            .unwrap();
            let sig = nsh_updater::sign(&keys.secret_b64, &manifest)
                .unwrap()
                .into_bytes();

            write_config(
                install_dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            let cfg = load_config(install_dir.path(), false).unwrap();

            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", manifest),
                ("https://updates.example.com/latest.json.sig", sig),
                (
                    "https://cdn.example.com/Dingo-1.6.0-windows-x64-setup.zip?token=abc",
                    zip_bytes,
                ),
            ]);

            let verified = download_update_with(&cfg, staging_dir.path(), &fetcher).unwrap();
            assert_eq!(verified.version, "1.6.0");
            assert_eq!(verified.installer_name, "Dingo-1.6.0-windows-x64-setup.exe");
            assert_eq!(fetcher.download_calls.load(Ordering::SeqCst), 1);

            // Second download reuses verified staged archive without hitting CDN again.
            download_update_with(&cfg, staging_dir.path(), &fetcher).unwrap();
            assert_eq!(fetcher.download_calls.load(Ordering::SeqCst), 1);

            // Install re-checks manifest and invokes launcher with sibling DingoUpdate.exe.
            let helper_exe = install_dir.path().join("DingoUpdate.exe");
            let launcher = RecordingLauncher::ok();
            install_update_with(
                &cfg,
                staging_dir.path(),
                &helper_exe,
                install_dir.path(),
                &fetcher,
                &launcher,
            )
            .unwrap();
            let launches = launcher.launches.lock().unwrap();
            assert_eq!(launches.len(), 1);
            assert_eq!(launches[0], (helper_exe, install_dir.path().to_path_buf()));
        }

        #[test]
        fn rejects_bad_signature_downgrade_wrong_platform_and_hash_mismatch() {
            let install_dir = TempDir::new();
            let staging_dir = TempDir::new();
            let keys = test_keypair();
            let zip_bytes = make_zip(&[("Dingo-1.6.0-windows-x64-setup.exe", b"payload")]);
            let zip_sha = nsh_updater::sha256(&zip_bytes);

            write_config(
                install_dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            let cfg = load_config(install_dir.path(), false).unwrap();

            // 1. Bad signature.
            let manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": {
                    "windows-x86_64": {
                        "url": "https://cdn.example.com/app.zip",
                        "sha256": zip_sha
                    }
                }
            }))
            .unwrap();
            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", manifest.clone()),
                (
                    "https://updates.example.com/latest.json.sig",
                    B64.encode([0u8; 64]).into_bytes(),
                ),
            ]);
            assert!(fetch_and_verify_manifest(&cfg, &fetcher, false).is_err());

            // 2. Same or older version rejected.
            let old_manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.5.0",
                "platforms": {
                    "windows-x86_64": {
                        "url": "https://cdn.example.com/app.zip",
                        "sha256": zip_sha
                    }
                }
            }))
            .unwrap();
            let old_sig = nsh_updater::sign(&keys.secret_b64, &old_manifest)
                .unwrap()
                .into_bytes();
            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", old_manifest),
                ("https://updates.example.com/latest.json.sig", old_sig),
            ]);
            let err = fetch_and_verify_manifest(&cfg, &fetcher, false).unwrap_err();
            assert!(err.contains("No newer"), "{err}");

            // 3. Wrong platform only.
            let mac_manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": {
                    "macos-aarch64": {
                        "url": "https://cdn.example.com/app.zip",
                        "sha256": zip_sha
                    }
                }
            }))
            .unwrap();
            let mac_sig = nsh_updater::sign(&keys.secret_b64, &mac_manifest)
                .unwrap()
                .into_bytes();
            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", mac_manifest),
                ("https://updates.example.com/latest.json.sig", mac_sig),
            ]);
            assert!(fetch_and_verify_manifest(&cfg, &fetcher, false).is_err());

            // 4. Archive hash mismatch removes .part and leaves no update.zip.
            let sig = nsh_updater::sign(&keys.secret_b64, &manifest)
                .unwrap()
                .into_bytes();
            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", manifest),
                ("https://updates.example.com/latest.json.sig", sig),
                (
                    "https://cdn.example.com/app.zip",
                    b"tampered-bytes".to_vec(),
                ),
            ]);
            assert!(download_update_with(&cfg, staging_dir.path(), &fetcher).is_err());
            assert!(!staging_dir.path().join(STAGED_ARCHIVE_NAME).exists());
            assert!(!staging_dir.path().join(STAGED_PART_NAME).exists());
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
        fn install_rejects_missing_or_tampered_staged_archive_without_launching() {
            let install_dir = TempDir::new();
            let staging_dir = TempDir::new();
            let keys = test_keypair();
            let zip_bytes = make_zip(&[("Dingo-1.6.0-windows-x64-setup.exe", b"good")]);
            let zip_sha = nsh_updater::sha256(&zip_bytes);

            let manifest = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": {
                    "windows-x86_64": {
                        "url": "https://cdn.example.com/app.zip",
                        "sha256": zip_sha
                    }
                }
            }))
            .unwrap();
            let sig = nsh_updater::sign(&keys.secret_b64, &manifest)
                .unwrap()
                .into_bytes();

            write_config(
                install_dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            let cfg = load_config(install_dir.path(), false).unwrap();
            let fetcher = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", manifest),
                ("https://updates.example.com/latest.json.sig", sig),
            ]);
            let launcher = RecordingLauncher::ok();
            let helper_exe = install_dir.path().join("DingoUpdate.exe");

            // Missing file.
            assert!(
                install_update_with(
                    &cfg,
                    staging_dir.path(),
                    &helper_exe,
                    install_dir.path(),
                    &fetcher,
                    &launcher,
                )
                .is_err()
            );
            assert!(launcher.launches.lock().unwrap().is_empty());

            // Tampered file.
            fs::write(staging_dir.path().join(STAGED_ARCHIVE_NAME), b"evil").unwrap();
            assert!(
                install_update_with(
                    &cfg,
                    staging_dir.path(),
                    &helper_exe,
                    install_dir.path(),
                    &fetcher,
                    &launcher,
                )
                .is_err()
            );
            assert!(launcher.launches.lock().unwrap().is_empty());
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

            #[cfg(not(target_os = "windows"))]
            {
                let parsed: serde_json::Value =
                    serde_json::from_str(&super::super::request("download")).unwrap();
                assert_eq!(parsed["ok"], false);
                assert!(parsed["error"].as_str().unwrap().contains("Windows"));
            }
        }

        #[test]
        fn validates_urls_installer_names_and_manifest_constraints() {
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

            let install_dir = TempDir::new();
            let keys = test_keypair();
            write_config(
                install_dir.path(),
                json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }),
            );
            let cfg = load_config(install_dir.path(), false).unwrap();
            let valid_sha = "a".repeat(64);

            // Missing sha256 rejected.
            let m_no_sha = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": { "windows-x86_64": { "url": "https://cdn.example.com/a.zip" } }
            }))
            .unwrap();
            let s_no_sha = nsh_updater::sign(&keys.secret_b64, &m_no_sha).unwrap().into_bytes();
            let f = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", m_no_sha),
                ("https://updates.example.com/latest.json.sig", s_no_sha),
            ]);
            assert!(fetch_and_verify_manifest(&cfg, &f, false).is_err());

            // Non-.zip asset URL rejected.
            let m_exe = serde_json::to_vec(&json!({
                "id": "net.xvv.dingo",
                "version": "1.6.0",
                "platforms": { "windows-x86_64": { "url": "https://cdn.example.com/setup.exe", "sha256": valid_sha } }
            }))
            .unwrap();
            let s_exe = nsh_updater::sign(&keys.secret_b64, &m_exe).unwrap().into_bytes();
            let f = MockFetcher::new(vec![
                ("https://updates.example.com/latest.json", m_exe),
                ("https://updates.example.com/latest.json.sig", s_exe),
            ]);
            assert!(fetch_and_verify_manifest(&cfg, &f, false).is_err());
        }

        #[cfg(unix)]
        #[test]
        fn rejects_symlinked_config() {
            let dir = TempDir::new();
            let keys = test_keypair();
            let target = dir.path().join("real.json");
            fs::write(
                &target,
                serde_json::to_vec(&json!({
                    "id": "net.xvv.dingo",
                    "version": "1.5.0",
                    "url": "https://updates.example.com/latest.json",
                    "publicKey": keys.public_b64
                }))
                .unwrap(),
            )
            .unwrap();
            let assets = dir.path().join("nsh").join("assets");
            fs::create_dir_all(&assets).unwrap();
            std::os::unix::fs::symlink(&target, assets.join("nsh-updater.json")).unwrap();
            assert!(load_config(dir.path(), false).is_err());
        }
    }
}
