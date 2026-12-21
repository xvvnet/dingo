//! Desktop app updates: where the update bytes may come from.
//!
//! The one rule: **a configured Dingo server is the only source, and without one the official
//! GitHub release feed is.** Nothing falls back to the other.
//!
//! - With a Dingo server configured ([`fetch`]'s `server`), every request goes to that server's
//!   fixed reverse proxy of the official release feed (`/v1/updates/latest.json`,
//!   `/v1/updates/latest.json.sig`, `/v1/updates/<tag>/<asset>`). The manifest URL of the server,
//!   or an official release URL that has a counterpart there ([`map_asset_url`]), is fetched; any
//!   other URL is an error and is never sent anywhere. A failed request is an error: the caller
//!   shows it, and a signature that does not verify fails the check the same way. Redirects stay
//!   on the server's own origin and under its `/v1/updates/` route.
//! - Without a server, only the official repository's release URLs are fetched directly
//!   (`https://github.com/xvvnet/dingo/releases/...`), and redirects go only to GitHub's own
//!   release hosts over HTTPS.
//!
//! The proxy only changes *where bytes come from*: the manifest's Ed25519 signature, the package's
//! SHA-256 and its own checks are still done by the caller (NSH, or `windows_update`), so a hostile
//! or broken server can make an update unavailable but cannot install anything.

use std::io::Read;
use std::time::Duration;

use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};
use url::Url;

/// The official repository's release downloads. Keep in sync with `server/src/updates.rs`.
const OFFICIAL_HOST: &str = "github.com";
const OFFICIAL_OWNER: &str = "xvvnet";
const OFFICIAL_REPO: &str = "dingo";
/// Hosts GitHub redirects release downloads to (HTTPS only, direct mode).
const OFFICIAL_REDIRECT_HOSTS: [&str; 3] = [
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];
/// Route prefix of the server's proxy (`server/src/updates.rs`).
const PROXY_PREFIX: &str = "/v1/updates";
const MANIFEST_NAME: &str = "latest.json";
const SIGNATURE_NAME: &str = "latest.json.sig";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const METADATA_BODY_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_BODY_TIMEOUT: Duration = Duration::from_secs(45 * 60);
const MAX_REDIRECTS: usize = 10;
const CHUNK: usize = 64 * 1024;

/// Takes a piece of a body: its byte offset in the resource, the bytes, and the resource's total
/// size if known (the contract of NSH's `UpdaterSink`).
pub type Sink<'a> = &'a mut dyn FnMut(u64, &[u8], Option<u64>) -> Result<(), String>;

/// `1.6.3` for `v1.6.3`: strictly `vMAJOR.MINOR.PATCH`, as the release workflow tags.
fn tag_version(tag: &str) -> Option<&str> {
    let version = tag.strip_prefix('v')?;
    let mut parts = 0;
    for part in version.split('.') {
        parts += 1;
        let ok = !part.is_empty()
            && part.len() <= 9
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        if !ok {
            return None;
        }
    }
    (parts == 3).then_some(version)
}

/// The files a release publishes that the apps fetch (the auto-update `.tar.gz` / `.zip`
/// archives, the `.dmg` / `-setup.exe` desktop installers, and the Android `.apk` of the same
/// version).
fn is_release_asset(version: &str, name: &str) -> bool {
    [
        format!("Dingo-{version}-macos-aarch64.tar.gz"),
        format!("Dingo-{version}-macos-x86_64.tar.gz"),
        format!("Dingo-{version}-macos-arm64.dmg"),
        format!("Dingo-{version}-windows-x86_64.zip"),
        format!("Dingo-{version}-windows-x64-setup.exe"),
        format!("Dingo-{version}-android-arm64-v8a.apk"),
    ]
    .iter()
    .any(|allowed| allowed == name)
}

/// A file name of a release that is neither a package nor a manifest (release notes, ...): fetched
/// directly from the official release, never through a server.
fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// What an official release URL names.
#[derive(Debug, PartialEq, Eq)]
enum Official<'a> {
    /// `releases/latest/download/latest.json` of the newest release.
    LatestManifest,
    /// `releases/latest/download/latest.json.sig`.
    LatestSignature,
    /// A package or installer of one release.
    Asset { tag: &'a str, name: &'a str },
    /// Anything else of one release (its own manifest copy, notes): only the official host serves it.
    File,
}

/// Classifies `url` as exactly an official release URL, or `None`. Strict on purpose: URLs are
/// refused rather than normalised, so no spelling of another place passes as a release.
fn official(url: &str) -> Option<Official<'_>> {
    // Byte-level screening first: encodings, backslashes and controls never occur in a release URL
    // and are what path tricks are made of.
    if url
        .bytes()
        .any(|b| b == b'%' || b == b'\\' || b.is_ascii_control() || b == b' ')
    {
        return None;
    }
    let parsed = Url::parse(url).ok()?;
    // Parsing normalises (`/../`, case, default ports); a release URL is already in that form.
    if parsed.as_str() != url {
        return None;
    }
    if parsed.scheme() != "https"
        || parsed.host_str() != Some(OFFICIAL_HOST)
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    // Borrow the segments from `url` itself (the parse changed nothing, checked above).
    let path = url.strip_prefix("https://github.com/")?;
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 5 || segments[0] != OFFICIAL_OWNER || segments[1] != OFFICIAL_REPO {
        return None;
    }
    match segments.as_slice() {
        [_, _, "releases", "latest", "download", file] => match *file {
            MANIFEST_NAME => Some(Official::LatestManifest),
            SIGNATURE_NAME => Some(Official::LatestSignature),
            _ => None,
        },
        [_, _, "releases", "download", tag, name] => {
            let version = tag_version(tag)?;
            if is_release_asset(version, name) {
                Some(Official::Asset { tag, name })
            } else if is_plain_file_name(name) {
                Some(Official::File)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The configured Dingo server as the update proxy's base.
#[derive(Debug, Clone)]
struct Base {
    /// `https://host[:port][/prefix]`, no trailing slash.
    url: String,
    origin: (String, String, u16),
    /// The server's own path prefix, `""` or `/dingo`.
    prefix: String,
}

impl Base {
    fn parse(server_url: &str) -> Result<Self, String> {
        let url = crate::config::validate_api_url(server_url.trim())
            .map_err(|e| format!("the configured Dingo server cannot serve updates: {e}"))?;
        let parsed = Url::parse(&url).map_err(|e| format!("invalid Dingo server URL: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or("the configured Dingo server has no host")?
            .to_ascii_lowercase();
        let port = parsed
            .port_or_known_default()
            .ok_or("the configured Dingo server has no port")?;
        Ok(Self {
            origin: (parsed.scheme().to_owned(), host, port),
            prefix: parsed.path().trim_end_matches('/').to_owned(),
            url,
        })
    }

    fn route(&self, rest: &str) -> String {
        format!("{}{PROXY_PREFIX}/{rest}", self.url)
    }

    /// Whether `url` is on this server's origin under its update route.
    fn owns(&self, url: &Url) -> bool {
        let same_origin = url.username().is_empty()
            && url.password().is_none()
            && url.scheme() == self.origin.0
            && url.host_str().map(str::to_ascii_lowercase).as_deref() == Some(&self.origin.1)
            && url.port_or_known_default() == Some(self.origin.2);
        let route = format!("{}{PROXY_PREFIX}/", self.prefix);
        same_origin && url.path().starts_with(&route)
    }

    /// The URL to fetch for `url` when this server is the source: its own manifest or signature
    /// (exactly), a versioned asset of its route (exactly), or an official release URL that has a
    /// counterpart on it. Everything else is refused.
    fn target(&self, url: &str) -> Result<String, String> {
        if let Some(rest) = url.strip_prefix(&format!("{}{PROXY_PREFIX}/", self.url)) {
            let known = match rest.split('/').collect::<Vec<_>>().as_slice() {
                [MANIFEST_NAME] | [SIGNATURE_NAME] => true,
                [tag, name] => {
                    tag_version(tag).is_some_and(|version| is_release_asset(version, name))
                }
                _ => false,
            };
            if known && !url.bytes().any(|b| b == b'%' || b == b'\\' || b == b'?' || b == b'#') {
                return Ok(url.to_owned());
            }
        } else if let Some(mapped) = self.map_official(url) {
            return Ok(mapped);
        }
        Err("refusing an update URL that the configured Dingo server does not serve".to_owned())
    }

    fn map_official(&self, url: &str) -> Option<String> {
        match official(url)? {
            Official::LatestManifest => Some(self.route(MANIFEST_NAME)),
            Official::LatestSignature => Some(self.route(SIGNATURE_NAME)),
            Official::Asset { tag, name } => Some(self.route(&format!("{tag}/{name}"))),
            Official::File => None,
        }
    }
}

/// The update manifest on the configured server (`None` when no valid server is configured).
/// Its signature is next to it (`latest.json.sig`), as for the official feed.
pub fn manifest_url(server_url: &str) -> Option<String> {
    Base::parse(server_url)
        .ok()
        .map(|base| base.route(MANIFEST_NAME))
}

/// The configured server's URL for the official release URL `url`, or `None` if `url` is not
/// exactly an official release package, installer or latest manifest / signature (or no valid
/// server is configured).
pub fn map_asset_url(server_url: &str, url: &str) -> Option<String> {
    Base::parse(server_url).ok()?.map_official(url)
}

/// What a request may reach, and which redirects it may follow.
enum Policy {
    /// Only the configured Dingo server's update route.
    Proxy(Base),
    /// Only the official GitHub release feed, and GitHub's release hosts for its redirects.
    Direct,
}

impl Policy {
    /// Whether a redirect from `from` to `next` may be followed.
    fn redirect_allowed(&self, from: &Url, next: &Url) -> bool {
        if !next.username().is_empty() || next.password().is_some() {
            return false;
        }
        if next.scheme() == "http" && from.scheme() == "https" {
            return false;
        }
        match self {
            Self::Proxy(base) => base.owns(next),
            Self::Direct => {
                if next.scheme() != "https" || next.port().is_some() {
                    return false;
                }
                match next.host_str().map(str::to_ascii_lowercase).as_deref() {
                    // GitHub's own host stays on the official repository's releases.
                    Some(OFFICIAL_HOST) => official(next.as_str()).is_some(),
                    Some(host) => OFFICIAL_REDIRECT_HOSTS.contains(&host),
                    None => false,
                }
            }
        }
    }
}

fn agent(body_timeout: Duration) -> Agent {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let config = Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_recv_response(Some(RESPONSE_TIMEOUT))
        .timeout_recv_body(Some(body_timeout))
        .user_agent(crate::user_agent())
        .build();
    Agent::new_with_config(config)
}

/// Whether `url` names a package download (long transfer) rather than small metadata.
fn is_download(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    [".tar.gz", ".zip", ".dmg", ".nshpkg", ".exe", ".apk"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

/// `start` and `total` of `Content-Range: bytes start-end/total`.
fn parse_content_range(value: &str) -> Option<(u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes")?.trim_start();
    let (span, total) = rest.split_once('/')?;
    let (start, _end) = span.split_once('-')?;
    let total = total.trim().parse::<u64>().ok();
    Some((start.trim().parse().ok()?, total))
}

/// Gets `url` from byte `from` on and hands each piece to `sink`, as NSH's updater transport
/// must: `Range: bytes=<from>-` when resuming, redirects followed over the allowed hosts only, a
/// server that ignores the range sending from offset `0`, a `416` sending no pieces.
///
/// `server_url` is the configured Dingo server: `Some` non-empty means updates come from that
/// server and nothing else (an invalid server URL is an error, not a reason to go to GitHub);
/// `None` or empty means the official GitHub release feed. See the module documentation.
pub fn fetch(server_url: Option<&str>, url: &str, from: u64, sink: Sink<'_>) -> Result<(), String> {
    match server_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(server) => {
            let base = Base::parse(server)?;
            let target = base.target(url)?;
            fetch_url(&target, from, &Policy::Proxy(base), sink)
        }
        None => {
            if official(url).is_none() {
                return Err(
                    "refusing an update URL that is not an official release of the Dingo repository"
                        .to_owned(),
                );
            }
            fetch_url(url, from, &Policy::Direct, sink)
        }
    }
}

fn fetch_url(target: &str, from: u64, policy: &Policy, sink: Sink<'_>) -> Result<(), String> {
    let mut current = Url::parse(target).map_err(|e| format!("invalid update URL: {e}"))?;
    let agent = agent(if is_download(&current) {
        DOWNLOAD_BODY_TIMEOUT
    } else {
        METADATA_BODY_TIMEOUT
    });

    for _ in 0..=MAX_REDIRECTS {
        let mut request = agent
            .get(current.as_str())
            .header("Accept-Encoding", "identity");
        if from > 0 {
            request = request.header("Range", format!("bytes={from}-"));
        }
        let response = request
            .call()
            .map_err(|e| format!("{}: {e}", current.host_str().unwrap_or("update server")))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("redirect (HTTP {status}) without a location"))?;
            let next = current
                .join(location)
                .map_err(|e| format!("invalid redirect URL: {e}"))?;
            if !policy.redirect_allowed(&current, &next) {
                return Err(format!(
                    "refusing a redirect of the update download to {}",
                    next.host_str().unwrap_or("another place")
                ));
            }
            current = next;
            continue;
        }
        let (at, total) = match status {
            // Nothing past what is already there.
            416 => return Ok(()),
            206 => response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .ok_or("partial response without a valid content range")?,
            200 => (
                0,
                response
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok()),
            ),
            other => return Err(format!("update server returned HTTP {other}")),
        };
        let mut reader = response.into_body().into_reader();
        let mut buf = vec![0u8; CHUNK];
        let mut offset = at;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("failed reading update data: {e}"))?;
            if n == 0 {
                return Ok(());
            }
            sink(offset, &buf[..n], total)?;
            offset += n as u64;
        }
    }
    Err("too many redirects".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    const SERVER: &str = "https://dingo.example.com";
    const ASSET: &str = "Dingo-1.6.3-windows-x86_64.zip";

    fn official_url(tag: &str, asset: &str) -> String {
        format!("https://github.com/xvvnet/dingo/releases/download/{tag}/{asset}")
    }

    #[test]
    fn manifest_comes_from_the_configured_server() {
        assert_eq!(
            manifest_url("https://dingo.example.com").as_deref(),
            Some("https://dingo.example.com/v1/updates/latest.json")
        );
        // A server under a path prefix keeps it.
        assert_eq!(
            manifest_url("https://example.com/dingo").as_deref(),
            Some("https://example.com/dingo/v1/updates/latest.json")
        );
        assert_eq!(
            manifest_url("http://127.0.0.1:8787").as_deref(),
            Some("http://127.0.0.1:8787/v1/updates/latest.json")
        );
        for bad in [
            "",
            "http://example.com",
            "https://u:p@example.com",
            "ftp://example.com",
            "not a url",
        ] {
            assert_eq!(manifest_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn official_release_assets_map_to_the_servers_proxy() {
        for asset in [
            "Dingo-1.6.3-macos-aarch64.tar.gz",
            "Dingo-1.6.3-macos-x86_64.tar.gz",
            "Dingo-1.6.3-macos-arm64.dmg",
            "Dingo-1.6.3-windows-x64-setup.exe",
            "Dingo-1.6.3-android-arm64-v8a.apk",
            ASSET,
        ] {
            assert_eq!(
                map_asset_url(SERVER, &official_url("v1.6.3", asset)),
                Some(format!("{SERVER}/v1/updates/v1.6.3/{asset}")),
                "{asset}"
            );
        }
        assert_eq!(
            map_asset_url("https://example.com/dingo", &official_url("v1.6.3", ASSET)),
            Some(format!(
                "https://example.com/dingo/v1/updates/v1.6.3/{ASSET}"
            ))
        );
        // The newest release's manifest and signature, as the packaged official URL names them.
        for (file, route) in [
            ("latest.json", "latest.json"),
            ("latest.json.sig", "latest.json.sig"),
        ] {
            assert_eq!(
                map_asset_url(
                    SERVER,
                    &format!("https://github.com/xvvnet/dingo/releases/latest/download/{file}")
                ),
                Some(format!("{SERVER}/v1/updates/{route}"))
            );
        }
    }

    #[test]
    fn anything_else_is_not_mapped() {
        let ok = official_url("v1.6.3", ASSET);
        assert!(map_asset_url(SERVER, &ok).is_some());
        let cases = [
            // Other hosts, schemes, ports, credentials.
            "https://example.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com.evil.example/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "http://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com:8443/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://user@github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://objects.githubusercontent.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            // Other repositories and paths.
            "https://github.com/evil/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/other/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/latest/download/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/archive/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/extra/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/",
            // Tags and assets the repository does not publish.
            "https://github.com/xvvnet/dingo/releases/download/1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6/Dingo-1.6-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3-rc.1/Dingo-1.6.3-rc.1-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.2-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.2-windows-x64-setup.exe",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.2-macos-arm64.dmg",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.2-android-arm64-v8a.apk",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-android-arm64-v8a.apk.sig",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-android-universal.apk",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip.sig",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/notes.md",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/latest.json",
            // Query, fragment, encodings, traversal.
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip?token=1",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip#x",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/%44ingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/../v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/..%2fDingo-1.6.3-windows-x86_64.zip",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3\\Dingo-1.6.3-windows-x86_64.zip",
            " https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "HTTPS://GITHUB.COM/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            // Relative and junk.
            "/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
            "",
            "https://github.com",
        ];
        for url in cases {
            assert_eq!(map_asset_url(SERVER, url), None, "{url:?}");
        }
        // No usable server, nothing to map to.
        assert_eq!(map_asset_url("", &ok), None);
        assert_eq!(map_asset_url("http://example.com", &ok), None);
    }

    #[test]
    fn a_configured_server_serves_only_its_own_update_urls() {
        let base = Base::parse(SERVER).unwrap();
        let ok = |url: &str| base.target(url).is_ok();
        // Its own routes, exactly.
        assert!(ok("https://dingo.example.com/v1/updates/latest.json"));
        assert!(ok("https://dingo.example.com/v1/updates/latest.json.sig"));
        assert!(ok(&format!("{SERVER}/v1/updates/v1.6.3/{ASSET}")));
        assert!(ok(&format!(
            "{SERVER}/v1/updates/v1.6.3/Dingo-1.6.3-android-arm64-v8a.apk"
        )));
        // Official release URLs map; unmatched ones are refused, not requested as they are.
        assert!(ok(&official_url("v1.6.3", ASSET)));
        assert!(ok(&official_url(
            "v1.6.3",
            "Dingo-1.6.3-android-arm64-v8a.apk"
        )));
        assert!(!ok(&official_url(
            "v1.6.3",
            "Dingo-1.6.2-android-arm64-v8a.apk"
        )));
        assert!(!ok(&official_url("v1.6.3", "Dingo-1.6.2-windows-x86_64.zip")));
        assert!(!ok(&official_url("v1.6.3", "notes.md")));
        assert!(!ok(
            "https://github.com/evil/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip"
        ));
        for bad in [
            "https://other.example.com/v1/updates/latest.json",
            "https://dingo.example.com/v1/updates/latest.json?x=1",
            "https://dingo.example.com/v1/updates/latest.json#x",
            "https://dingo.example.com/v1/updates/%6catest.json",
            "https://dingo.example.com/v1/updates/../accounts",
            "https://dingo.example.com/v1/updates/v1.6.3/other.zip",
            "https://dingo.example.com/v1/updates/v1.6/Dingo-1.6-windows-x86_64.zip",
            "https://dingo.example.com/v1/updates/v1.6.3/x/Dingo-1.6.3-windows-x86_64.zip",
            "https://dingo.example.com/v1/login",
            "http://dingo.example.com/v1/updates/latest.json",
            "https://dingo.example.com:8443/v1/updates/latest.json",
            "https://example.com/latest.json",
            "file:///etc/passwd",
            "",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn without_a_server_only_official_releases_are_fetched() {
        for good in [
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json.sig",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/latest.json",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-macos-arm64.dmg",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-android-arm64-v8a.apk",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/notes.zh-CN.md",
        ] {
            assert!(official(good).is_some(), "{good}");
        }
        for bad in [
            "https://example.com/latest.json",
            "http://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            "https://objects.githubusercontent.com/x",
            "https://github.com/xvvnet/dingo/releases/latest/download/other.json",
            "https://github.com/xvvnet/dingo/releases/download/latest/latest.json",
            "https://github.com/xvvnet/dingo/raw/main/latest.json",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/.hidden",
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/a%2fb",
        ] {
            assert!(official(bad).is_none(), "{bad}");
            // And the transport refuses to send them anywhere.
            let err = fetch(None, bad, 0, &mut |_, _, _| Ok(())).unwrap_err();
            assert!(err.contains("official release"), "{bad}: {err}");
        }
        // An unusable server is an error, never a way to GitHub.
        let err = fetch(
            Some("http://example.com"),
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            0,
            &mut |_, _, _| panic!("must not fetch"),
        )
        .unwrap_err();
        assert!(err.contains("cannot serve updates"), "{err}");
    }

    #[test]
    fn redirects_stay_where_the_source_allows() {
        let u = |s: &str| Url::parse(s).unwrap();
        let from = u("https://github.com/xvvnet/dingo/releases/latest/download/latest.json");
        let direct = Policy::Direct;
        for next in [
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/latest.json",
            "https://release-assets.githubusercontent.com/a/b?sig=1&x=2",
            "https://objects.githubusercontent.com/a",
            "https://github-releases.githubusercontent.com/a",
        ] {
            assert!(direct.redirect_allowed(&from, &u(next)), "{next}");
        }
        for next in [
            "http://github.com/xvvnet/dingo/releases/download/v1.6.3/latest.json",
            "https://github.com/evil/dingo/releases/download/v1.6.3/latest.json",
            "https://github.com/login",
            "https://evil.example/x",
            "https://github.com.evil.example/x",
            "https://user:pw@release-assets.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com:8443/a",
            "https://127.0.0.1/x",
            "file:///etc/passwd",
        ] {
            assert!(!direct.redirect_allowed(&from, &u(next)), "{next}");
        }

        let proxy = Policy::Proxy(Base::parse("https://example.com/dingo").unwrap());
        let from = u("https://example.com/dingo/v1/updates/latest.json");
        assert!(proxy.redirect_allowed(
            &from,
            &u("https://example.com/dingo/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip")
        ));
        for next in [
            "https://example.com/dingo/v1/login",
            "https://example.com/other/v1/updates/latest.json",
            "https://example.com/v1/updates/latest.json",
            "http://example.com/dingo/v1/updates/latest.json",
            "https://evil.example/dingo/v1/updates/latest.json",
            "https://release-assets.githubusercontent.com/a",
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
            "https://example.com:8443/dingo/v1/updates/latest.json",
        ] {
            assert!(!proxy.redirect_allowed(&from, &u(next)), "{next}");
        }
    }

    /// A one-connection-at-a-time HTTP server on loopback. `routes` answers by request path.
    type RequestLog = Arc<Mutex<Vec<(String, Option<String>)>>>;

    struct Mock {
        base: String,
        requests: RequestLog,
    }

    fn mock(routes: impl Fn(&str, Option<&str>) -> Vec<u8> + Send + 'static) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let mut range = None;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = header.to_ascii_lowercase().strip_prefix("range:") {
                        range = Some(v.trim().to_owned());
                    }
                }
                log.lock().unwrap().push((path.clone(), range.clone()));
                let reply = routes(&path, range.as_deref());
                stream.write_all(&reply).unwrap();
            }
        });
        Mock { base, requests }
    }

    fn response(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\nConnection: close\r\n").into_bytes();
        for (k, v) in headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out
    }

    type Collected = (Vec<u8>, Vec<u64>, Option<u64>);

    fn collect(server: Option<&str>, url: &str, from: u64) -> Result<Collected, String> {
        let mut bytes = Vec::new();
        let mut offsets = Vec::new();
        let mut total = None;
        fetch(server, url, from, &mut |at, chunk, size| {
            offsets.push(at);
            total = size;
            bytes.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok((bytes, offsets, total))
    }

    const BODY: &[u8] = b"0123456789";
    const PACKAGE: &str = "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip";

    fn package_server() -> Mock {
        mock(|path, range| match (path, range) {
            (PACKAGE, None) => response("200 OK", &[], BODY),
            (PACKAGE, Some("bytes=4-")) => response(
                "206 Partial Content",
                &[("Content-Range", "bytes 4-9/10".to_owned())],
                &BODY[4..],
            ),
            (PACKAGE, Some(_)) => response(
                "416 Range Not Satisfiable",
                &[("Content-Range", "bytes */10".to_owned())],
                b"",
            ),
            ("/v1/updates/latest.json", _) => response("200 OK", &[], b"{}"),
            _ => response("404 Not Found", &[], b"no"),
        })
    }

    #[test]
    fn official_assets_are_downloaded_from_the_server_not_github() {
        let srv = package_server();
        let url = official_url("v1.6.3", ASSET);
        let (bytes, offsets, total) = collect(Some(&srv.base), &url, 0).unwrap();
        assert_eq!(bytes, BODY);
        assert_eq!(offsets[0], 0);
        assert_eq!(total, Some(10));
        let seen = srv.requests.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, PACKAGE);
    }

    #[test]
    fn resume_asks_for_the_rest_and_reports_its_offset() {
        let srv = package_server();
        let url = official_url("v1.6.3", ASSET);
        let (bytes, offsets, total) = collect(Some(&srv.base), &url, 4).unwrap();
        assert_eq!(bytes, &BODY[4..]);
        assert_eq!(offsets[0], 4);
        assert_eq!(total, Some(10));
        assert_eq!(
            srv.requests.lock().unwrap()[0].1.as_deref(),
            Some("bytes=4-")
        );
        // Nothing left to send: no pieces, no error.
        let (bytes, offsets, _) = collect(Some(&srv.base), &url, 99).unwrap();
        assert!(bytes.is_empty() && offsets.is_empty());
    }

    #[test]
    fn the_server_manifest_is_fetched_where_it_is_and_nothing_else_is() {
        let srv = package_server();
        let manifest = manifest_url(&srv.base).unwrap();
        assert_eq!(collect(Some(&srv.base), &manifest, 0).unwrap().0, b"{}");
        // The packaged official manifest URL maps to the same place.
        let official_manifest =
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json";
        assert_eq!(
            collect(Some(&srv.base), official_manifest, 0).unwrap().0,
            b"{}"
        );
        // Anything the server does not serve is refused without a request to anyone.
        let before = srv.requests.lock().unwrap().len();
        for url in [
            format!("{}/v1/accounts", srv.base),
            "https://example.com/latest.json".to_owned(),
            official_url("v1.6.3", "notes.md"),
        ] {
            assert!(collect(Some(&srv.base), &url, 0).is_err(), "{url}");
        }
        assert_eq!(srv.requests.lock().unwrap().len(), before);
    }

    #[test]
    fn a_failing_server_is_an_error_with_no_fallback_to_github() {
        let srv = package_server();
        // 404 from the server (an unpublished release): an error.
        let err = collect(
            Some(&srv.base),
            &official_url("v9.9.9", "Dingo-9.9.9-windows-x86_64.zip"),
            0,
        )
        .unwrap_err();
        assert!(err.contains("404"), "{err}");
        // A server that errors.
        let broken = mock(|_, _| response("500 Internal Server Error", &[], b"boom"));
        let err = collect(Some(&broken.base), &official_url("v1.6.3", ASSET), 0).unwrap_err();
        assert!(err.contains("500"), "{err}");
        assert_eq!(broken.requests.lock().unwrap().len(), 1);
        // A server that is down.
        let down = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        assert!(collect(Some(&down), &official_url("v1.6.3", ASSET), 0).is_err());
    }

    #[test]
    fn a_consumer_failure_is_returned_as_is() {
        let srv = package_server();
        // The consumer rejects the data (a hash mismatch, say): that must surface.
        let err = fetch(
            Some(&srv.base),
            &official_url("v1.6.3", ASSET),
            0,
            &mut |_, _, _| Err("sha256 mismatch".to_owned()),
        )
        .unwrap_err();
        assert_eq!(err, "sha256 mismatch");
    }

    #[test]
    fn a_server_cannot_redirect_the_download_elsewhere() {
        let target = mock(|_, _| response("200 OK", &[], b"elsewhere"));
        let target_base = target.base.clone();
        let srv = mock(move |path, _| match path {
            "/v1/updates/latest.json" => response(
                "302 Found",
                &[("Location", format!("{target_base}/stolen"))],
                b"",
            ),
            "/v1/updates/latest.json.sig" => response(
                "302 Found",
                &[("Location", "/v1/login".to_owned())],
                b"",
            ),
            "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip" => response(
                "302 Found",
                &[("Location", "file:///etc/passwd".to_owned())],
                b"",
            ),
            "/v1/updates/v1.6.3/Dingo-1.6.3-macos-arm64.dmg" => response(
                "302 Found",
                &[("Location", "/v1/updates/v1.6.3/Dingo-1.6.3-macos-arm64.dmg".to_owned())],
                b"",
            ),
            _ => response("404 Not Found", &[], b""),
        });
        for path in [
            "/v1/updates/latest.json",
            "/v1/updates/latest.json.sig",
            "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
        ] {
            let err = collect(Some(&srv.base), &format!("{}{path}", srv.base), 0).unwrap_err();
            assert!(err.contains("redirect"), "{path}: {err}");
        }
        assert!(target.requests.lock().unwrap().is_empty());
        let err = collect(
            Some(&srv.base),
            &official_url("v1.6.3", "Dingo-1.6.3-macos-arm64.dmg"),
            0,
        )
        .unwrap_err();
        assert!(err.contains("redirect"), "{err}");
    }

    #[test]
    fn a_redirect_within_the_servers_update_route_is_followed() {
        let srv = mock(|path, _| match path {
            "/v1/updates/latest.json" => response(
                "302 Found",
                &[("Location", "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip".to_owned())],
                b"",
            ),
            "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip" => {
                response("200 OK", &[], b"ok")
            }
            _ => response("404 Not Found", &[], b""),
        });
        let manifest = manifest_url(&srv.base).unwrap();
        assert_eq!(collect(Some(&srv.base), &manifest, 0).unwrap().0, b"ok");
    }

    #[test]
    fn content_range_is_read() {
        assert_eq!(parse_content_range("bytes 4-9/10"), Some((4, Some(10))));
        assert_eq!(parse_content_range("bytes 0-0/*"), Some((0, None)));
        assert_eq!(parse_content_range("items 1-2/3"), None);
        assert_eq!(parse_content_range("bytes */10"), None);
    }
}
