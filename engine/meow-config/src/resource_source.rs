//! Dingo addition, not part of upstream meow-rs.
//!
//! Where rule-set and geodata downloads come from. The host picks the source; every
//! download reads it when it starts, so a change applies to the next download, including
//! `interval:` refreshes of providers that are already loaded.
//!
//! - `dingo`: `GET {server}/v1/resources/proxy?url={url}` on the signed-in instance with
//!   `Authorization: Bearer {token}`. The token is sent to the instance only: a redirect
//!   from the instance is an error and is never followed.
//! - `direct`: the origin itself, with the headers the config declares for it.
//!
//! Both dial the physical network through `meow_common::connect_tcp_host`, which applies
//! the host's socket protection. Neither uses a proxy, `MATCH` or the other source. With no
//! source configured, downloads fail. Errors name the resource host, never the token, the
//! query, or a response body.

use crate::internal_http::{fetch_one, Outcome, MAX_BODY_BYTES, MAX_REDIRECTS};
use anyhow::{anyhow, bail, Result};
use parking_lot::{Mutex, RwLock};
use std::path::Path;
use std::sync::Arc;
use url::{Host, Url};

const PROXY_PATH: &str = "/v1/resources/proxy";
const MAX_FAILURES: usize = 8;

enum Source {
    Direct,
    Dingo { endpoint: Url, authorization: Secret },
}

/// Overwritten on drop. Has no `Debug` or `Display`, so it cannot be logged.
struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8 and the length does not change.
        for byte in unsafe { self.0.as_bytes_mut() } {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

static CURRENT: RwLock<Option<Arc<Source>>> = RwLock::new(None);
static GEODATA_FAILURES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Select the source for the next download. `source` is `dingo` (which needs `server_url`
/// and `token`) or `direct` (which drops any stored token). Invalid input clears the source,
/// so a stale token is never kept.
pub fn configure(
    source: &str,
    server_url: Option<&str>,
    token: Option<&str>,
) -> Result<(), String> {
    let parsed = parse(source, server_url, token);
    *CURRENT.write() = parsed.as_ref().ok().cloned();
    parsed.map(|_| ())
}

/// Forget the source and its token. Downloads fail until the next [`configure`].
pub fn clear() {
    *CURRENT.write() = None;
}

/// Whether a source is selected.
pub fn is_configured() -> bool {
    CURRENT.read().is_some()
}

fn parse(
    source: &str,
    server_url: Option<&str>,
    token: Option<&str>,
) -> Result<Arc<Source>, String> {
    match source {
        "direct" => Ok(Arc::new(Source::Direct)),
        "dingo" => {
            let token = token
                .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or("the Dingo resource source needs a valid login token")?;
            let endpoint = server_url
                .and_then(endpoint)
                .ok_or("the Dingo resource source needs a valid server URL")?;
            Ok(Arc::new(Source::Dingo {
                endpoint,
                authorization: Secret(format!("Bearer {token}")),
            }))
        }
        _ => Err("the engine resource source must be 'dingo' or 'direct'".to_string()),
    }
}

fn endpoint(server: &str) -> Option<Url> {
    let mut url = Url::parse(server).ok()?;
    let loopback = match url.host()? {
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    };
    // Plain HTTP would expose the token; only a local development server may use it.
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let path = format!("{}{PROXY_PATH}", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Some(url)
}

/// The host of `url`, for logs and errors. Paths and queries can carry credentials.
pub(crate) fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid URL".to_string())
}

/// Download a rule-set or geodata file from the current source.
///
/// `headers` are the ones the config declares for the origin. They are sent only on direct
/// downloads, and only to the origin the config names.
pub(crate) async fn fetch(url: &str, headers: &[(String, String)]) -> Result<Vec<u8>> {
    let source = CURRENT.read().clone();
    let host = host_of(url);
    match source.as_deref() {
        None => bail!("cannot download from {host}: no engine resource source is configured"),
        Some(Source::Direct) => fetch_direct(url, headers)
            .await
            .map_err(|e| anyhow!("direct download from {host} failed: {}", reason(&e))),
        Some(Source::Dingo {
            endpoint,
            authorization,
        }) => fetch_dingo(url, endpoint, authorization)
            .await
            .map_err(|e| anyhow!("Dingo resource proxy download for {host} failed: {}", reason(&e))),
    }
}

/// Say what failed in words that `ConfigFailure::classify` in dingo-core and
/// `dingo_error` in the Apple FFI recognize.
fn reason(error: &anyhow::Error) -> String {
    let text = error.to_string();
    let hint = match text.as_str() {
        "HTTP 400" => "invalid resource URL",
        "HTTP 401" => "status 401, login token rejected",
        "HTTP 403" => "status 403, resource address not allowed",
        "HTTP 413" => "resource too large",
        "HTTP 504" => "resource timed out",
        _ if text.starts_with("connect to ") => return format!("network error: {text}"),
        _ => return text,
    };
    format!("{text} ({hint})")
}

async fn fetch_direct(url: &str, headers: &[(String, String)]) -> Result<Vec<u8>> {
    let mut current = Url::parse(url).map_err(|e| anyhow!("invalid URL: {e}"))?;
    let mut headers = headers.to_vec();
    for _ in 0..=MAX_REDIRECTS {
        match fetch_one(&current, None, &headers, MAX_BODY_BYTES).await? {
            Outcome::Body(response) => return Ok(response.body),
            Outcome::Redirect(next) => {
                let next = current
                    .join(&next)
                    .map_err(|e| anyhow!("bad redirect Location: {e}"))?;
                if current.origin() != next.origin() {
                    // Any custom header may be a credential for the first origin.
                    headers.retain(|(name, _)| name.eq_ignore_ascii_case("user-agent"));
                }
                current = next;
            }
        }
    }
    bail!("too many redirects (> {MAX_REDIRECTS})")
}

async fn fetch_dingo(url: &str, endpoint: &Url, authorization: &Secret) -> Result<Vec<u8>> {
    let mut resource = Url::parse(url).map_err(|e| anyhow!("invalid URL: {e}"))?;
    if resource.scheme() != "https" {
        bail!("invalid resource URL: unsupported scheme, only https can be proxied; change it or use the direct source");
    }
    resource.set_fragment(None);
    let mut request = endpoint.clone();
    request
        .query_pairs_mut()
        .append_pair("url", resource.as_str());
    let headers = [("Authorization".to_string(), authorization.0.clone())];
    let outcome = fetch_one(&request, None, &headers, MAX_BODY_BYTES).await;
    let [(_, value)] = headers;
    drop(Secret(value));
    match outcome? {
        Outcome::Body(response) => Ok(response.body),
        Outcome::Redirect(_) => bail!("HTTP redirect from the Dingo server refused"),
    }
}

/// Remember why a geodata file is missing. The config build that follows only reports the
/// missing file.
pub(crate) fn record_geodata_failure(dest: &Path, error: &anyhow::Error) {
    let file = dest.file_name().unwrap_or_default().to_string_lossy();
    let lower = file.to_ascii_lowercase();
    let kind = if lower.contains("asn") {
        "ASN mmdb"
    } else if lower.contains("geosite") {
        "geosite database"
    } else {
        "geoip mmdb"
    };
    let mut failures = GEODATA_FAILURES.lock();
    if failures.len() < MAX_FAILURES {
        failures.push(format!("{kind} {file}: {error}"));
    }
}

/// Take the geodata failures recorded since the last call, for the host's error message.
pub fn take_geodata_failures() -> Vec<String> {
    std::mem::take(&mut *GEODATA_FAILURES.lock())
}
