//! Signed manifest fetch, HTTPS-only transport, and verified archive download.
//!
//! Reuses `nsh-updater` 0.10.0 and `shared_update` (`ext/dingo-native/src/windows_update.rs`)
//! verification helpers so the elevated helper enforces the same pinned-key and digest contract
//! as `Dingo.exe`, while never accepting arbitrary URLs, keys, or HTTP downgrades.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nsh_updater::{Config, Download};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};
use url::Url;

use crate::shared_update::{VerifiedUpdate, expected_installer_name};

pub const TARGET_PLATFORM: &str = "windows-x86_64";
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
pub const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_VERSION_LEN: usize = 128;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_REDIRECTS: u32 = 5;
const COPY_BUF_SIZE: usize = 64 * 1024;

pub const STAGED_ARCHIVE_NAME: &str = "update.zip";
const STAGED_PART_NAME: &str = "update.zip.part";

pub trait HttpFetcher {
    fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, String>;
    fn download_to_writer(
        &self,
        url: &str,
        max_bytes: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<u64, String>;
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub struct UreqFetcher {
    metadata_agent: Agent,
    download_agent: Agent,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl UreqFetcher {
    pub fn new(user_agent: &str) -> Self {
        Self {
            metadata_agent: build_agent(user_agent, METADATA_TIMEOUT),
            download_agent: build_agent(user_agent, DOWNLOAD_TIMEOUT),
        }
    }

    fn open_following_redirects(
        &self,
        agent: &Agent,
        initial_url: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, String> {
        let mut current = validate_https_url(initial_url)?;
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
                // Every redirect hop must remain HTTPS without embedded credentials.
                current = validate_https_url(next.as_str())?;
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

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn format_user_agent(version: &str) -> String {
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

/// Validate that a URL is strictly `https://` with a host and no embedded credentials.
pub fn validate_https_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid update URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Update URL must not contain credentials.".to_owned());
    }
    if url.host().is_none() {
        return Err("Update URL must include a host.".to_owned());
    }
    if url.scheme() != "https" {
        return Err("Update URL must use HTTPS.".to_owned());
    }
    Ok(url)
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse `nsh-updater.json` bytes and require a pinned Ed25519 public key plus HTTPS feed URLs.
pub fn parse_and_validate_config(bytes: &[u8]) -> Result<Config, String> {
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err("Update configuration exceeds maximum allowed size.".to_owned());
    }
    let config = Config::parse(bytes).map_err(|e| format!("Invalid update configuration: {e}"))?;
    if !config.has_source() {
        return Err("Update configuration does not specify a release source.".to_owned());
    }
    if config.public_key.is_none() || config.signature_url().is_none() {
        return Err(
            "Update configuration must include a pinned publicKey for signed updates.".to_owned(),
        );
    }
    let manifest_url = config.manifest_url();
    validate_https_url(&manifest_url)?;
    if let Some(sig_url) = config.signature_url() {
        validate_https_url(&sig_url)?;
    }
    Ok(config)
}

/// Fetch `latest.json` and `latest.json.sig` over HTTPS and verify them against the pinned key.
pub fn fetch_and_verify_manifest(
    config: &Config,
    fetcher: &dyn HttpFetcher,
) -> Result<VerifiedUpdate, String> {
    if !config.has_source() {
        return Err("Update configuration does not specify a release source.".to_owned());
    }
    let sig_url = config
        .signature_url()
        .filter(|_| config.public_key.is_some())
        .ok_or_else(|| {
            "Update configuration must include a pinned publicKey for signed updates.".to_owned()
        })?;
    let manifest_url = config.manifest_url();
    validate_https_url(&manifest_url)?;
    validate_https_url(&sig_url)?;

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

    let parsed_asset_url = validate_https_url(&available.url)?;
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

/// Download the verified update `.zip` directly into a fresh admin-only `dest_dir`,
/// streaming through `nsh_updater::Download` for SHA-256 and size verification.
pub fn download_verified_archive(
    fetcher: &dyn HttpFetcher,
    update: &VerifiedUpdate,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let max_bytes = update
        .size
        .map_or(MAX_ARCHIVE_BYTES, |s| s.min(MAX_ARCHIVE_BYTES));
    if max_bytes == 0 {
        return Err("Update archive size is out of bounds.".to_owned());
    }

    let part_path = dest_dir.join(STAGED_PART_NAME);
    remove_file_if_exists(&part_path)?;

    let mut part_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| format!("Failed to create temporary update archive: {e}"))?;

    let mut verifier = Download::new(&update.sha256, update.size);
    let result = (|| -> Result<(), String> {
        let written = fetcher.download_to_writer(&update.url, max_bytes, &mut |chunk| {
            verifier
                .update(chunk)
                .map_err(|e| format!("Update download verification failed: {e}"))?;
            part_file
                .write_all(chunk)
                .map_err(|e| format!("Failed writing update archive: {e}"))
        })?;
        if written == 0 {
            return Err("Downloaded update archive is empty.".to_owned());
        }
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
    if let Err(err) = result {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    let archive_path = dest_dir.join(STAGED_ARCHIVE_NAME);
    remove_file_if_exists(&archive_path)?;
    fs::rename(&part_path, &archive_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        format!("Failed to finalize downloaded update archive: {e}")
    })?;
    Ok(archive_path)
}

pub fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => fs::remove_file(path)
            .map_err(|e| format!("Failed to remove temporary update file: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to inspect temporary update file: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_https_url_enforces_https_and_no_credentials() {
        assert!(validate_https_url("https://releases.example.com/latest.json").is_ok());
        assert!(validate_https_url("http://releases.example.com/latest.json").is_err());
        assert!(validate_https_url("http://127.0.0.1:8080/latest.json").is_err());
        assert!(validate_https_url("http://localhost/latest.json").is_err());
        assert!(validate_https_url("file:///C:/Windows/System32/cmd.exe").is_err());
        assert!(validate_https_url("https://user:pass@releases.example.com/latest.json").is_err());
        assert!(validate_https_url("https://user@releases.example.com/latest.json").is_err());
        assert!(validate_https_url("not-a-url").is_err());
    }

    #[test]
    fn format_user_agent_sanitizes_version() {
        assert_eq!(format_user_agent("1.2.3"), "Dingo/1.2.3");
        assert_eq!(format_user_agent(" 1.2.3-rc.1 "), "Dingo/1.2.3-rc.1");
        assert_eq!(format_user_agent(""), "Dingo/updater");
        assert_eq!(format_user_agent("1.0\r\nEvil: 1"), "Dingo/updater");
    }

    #[test]
    fn read_bounded_rejects_oversized_input() {
        let data = vec![b'a'; 10];
        let mut cursor = io::Cursor::new(&data);
        let mut out = Vec::new();
        assert!(
            read_bounded(&mut cursor, 5, |c| {
                out.extend_from_slice(c);
                Ok(())
            })
            .is_err()
        );
    }
}
