//! Streaming reverse proxy for the official Dingo desktop update feed.
//!
//! Clients that cannot reach GitHub directly fetch the signed update manifest and the versioned
//! installers through the self-hosted server instead:
//!
//! - `GET|HEAD /v1/updates/latest.json`
//! - `GET|HEAD /v1/updates/latest.json.sig`
//! - `GET|HEAD /v1/updates/{tag}/{asset}`
//!
//! The proxy is deliberately dumb and deliberately narrow:
//!
//! - The upstream is fixed in code (`github.com/xvvnet/dingo/releases`); a request names a release
//!   only by tag and asset, and both must match the repository's version rules exactly
//!   (`vX.Y.Z`, `Dingo-X.Y.Z-<platform>.<ext>` for the same `X.Y.Z`). Nothing the caller sends is
//!   ever used as a URL, so it cannot be pointed at another host or path.
//! - Redirects (GitHub answers with one to its asset CDN) are followed here, one hop at a time,
//!   over HTTPS only and only to the fixed set of GitHub release hosts.
//! - Bodies are streamed straight through: nothing touches the disk and nothing is cached. The
//!   manifest and its signature are returned byte for byte, so the server never needs (or sees)
//!   the update signing key; clients verify the original signature, the SHA-256 and the package.
//! - Conditional and range requests (`Range`, `If-Range`, `If-None-Match`, `If-Modified-Since`)
//!   go upstream and `206`/`304`/`416` come back with the headers a client needs to resume.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    HeaderName, ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED,
    LOCATION, RANGE, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use tokio::sync::Semaphore;
use url::Url;

use crate::api::AppState;

/// The only release repository updates are served from.
pub const OFFICIAL_RELEASES_URL: &str = "https://github.com/xvvnet/dingo/releases";
/// Hosts GitHub redirects release downloads to (HTTPS only).
const OFFICIAL_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed to get response headers (across redirects) before answering `504`.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// A body that sends nothing for this long is cut off.
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Concurrent proxied transfers; more are told to retry shortly instead of piling up.
pub const DEFAULT_MAX_STREAMS: usize = 16;
pub(crate) const MAX_FORWARDED_HEADER_BYTES: usize = 512;

/// Request headers passed upstream. Nothing else (cookies, authorization, ...) is.
const FORWARDED_REQUEST_HEADERS: &[HeaderName] =
    &[RANGE, IF_RANGE, IF_NONE_MATCH, IF_MODIFIED_SINCE];
/// Response headers passed back to the client.
pub(crate) const FORWARDED_RESPONSE_HEADERS: &[HeaderName] = &[
    CONTENT_TYPE,
    CONTENT_LENGTH,
    CONTENT_RANGE,
    ACCEPT_RANGES,
    ETAG,
    LAST_MODIFIED,
    CONTENT_ENCODING,
];

/// What a request asks for, after validation. Anything else is `404`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `latest.json` of the newest release.
    LatestManifest,
    /// `latest.json.sig` of the newest release.
    LatestSignature,
    /// An installer of one release.
    Asset { tag: String, name: String },
}

impl Target {
    /// Validates `{tag}/{asset}` against the repository's release naming.
    pub fn versioned(tag: &str, name: &str) -> Option<Self> {
        let version = tag_version(tag)?;
        if !asset_names(version).iter().any(|allowed| allowed == name) {
            return None;
        }
        Some(Self::Asset {
            tag: tag.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// `1.6.3` for `v1.6.3`; `None` for anything the release workflow would not tag
/// (strict `vMAJOR.MINOR.PATCH`, no leading zeros, no suffixes).
pub fn tag_version(tag: &str) -> Option<&str> {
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

/// The files a release of `version` publishes for the apps: the desktop auto-update archives
/// (`.tar.gz`, `.zip`), the desktop installers (`.dmg`, `-setup.exe`), and the Android `.apk` of
/// the same version. Keep in sync with `crates/dingo-core/src/update_proxy.rs`.
fn asset_names(version: &str) -> [String; 6] {
    [
        format!("Dingo-{version}-macos-aarch64.tar.gz"),
        format!("Dingo-{version}-macos-x86_64.tar.gz"),
        format!("Dingo-{version}-macos-arm64.dmg"),
        format!("Dingo-{version}-windows-x86_64.zip"),
        format!("Dingo-{version}-windows-x64-setup.exe"),
        format!("Dingo-{version}-android-arm64-v8a.apk"),
    ]
}

/// Where the proxy fetches from. [`UpdateProxy::official`] is the only configuration the server
/// binary uses; [`UpdateProxy::with_upstream`] exists so tests can stand in for GitHub.
pub struct UpdateProxy {
    releases: Url,
    redirect_hosts: Vec<String>,
    allow_plain_http: bool,
    header_timeout: Duration,
    body_idle_timeout: Duration,
    permits: Arc<Semaphore>,
    client: OnceLock<Result<reqwest::Client, String>>,
}

impl UpdateProxy {
    /// The official GitHub release feed.
    pub fn official() -> Self {
        Self::build(
            Url::parse(OFFICIAL_RELEASES_URL).expect("official releases URL"),
            OFFICIAL_REDIRECT_HOSTS
                .iter()
                .map(|h| (*h).to_owned())
                .collect(),
            false,
        )
    }

    /// A stand-in upstream for tests: `releases` replaces the official releases URL and plain
    /// HTTP is accepted for it and for redirects to `redirect_hosts`.
    pub fn with_upstream(releases: &str, redirect_hosts: &[&str]) -> Self {
        Self::build(
            Url::parse(releases.trim_end_matches('/')).expect("upstream releases URL"),
            redirect_hosts.iter().map(|h| (*h).to_owned()).collect(),
            true,
        )
    }

    fn build(releases: Url, redirect_hosts: Vec<String>, allow_plain_http: bool) -> Self {
        Self {
            releases,
            redirect_hosts,
            allow_plain_http,
            header_timeout: HEADER_TIMEOUT,
            body_idle_timeout: BODY_IDLE_TIMEOUT,
            permits: Arc::new(Semaphore::new(DEFAULT_MAX_STREAMS)),
            client: OnceLock::new(),
        }
    }

    pub fn with_timeouts(mut self, header: Duration, body_idle: Duration) -> Self {
        self.header_timeout = header;
        self.body_idle_timeout = body_idle;
        self
    }

    pub fn with_max_streams(mut self, max: usize) -> Self {
        self.permits = Arc::new(Semaphore::new(max.max(1)));
        self
    }

    /// The upstream URL for a validated target; the only place a URL is built.
    pub fn upstream_url(&self, target: &Target) -> String {
        let base = self.releases.as_str().trim_end_matches('/');
        match target {
            Target::LatestManifest => format!("{base}/latest/download/latest.json"),
            Target::LatestSignature => format!("{base}/latest/download/latest.json.sig"),
            Target::Asset { tag, name } => format!("{base}/download/{tag}/{name}"),
        }
    }

    fn client(&self) -> Result<&reqwest::Client, ProxyError> {
        self.client
            .get_or_init(|| {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .read_timeout(self.body_idle_timeout)
                    .user_agent(concat!("dingo-server/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|_| ProxyError::Internal)
    }

    fn redirect_allowed(&self, url: &Url) -> bool {
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let scheme_ok =
            url.scheme() == "https" || (self.allow_plain_http && url.scheme() == "http");
        scheme_ok
            && self
                .redirect_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Sends the request upstream, following only allowed redirects, and returns the first
    /// non-redirect response.
    async fn fetch(
        &self,
        method: &Method,
        target: &Target,
        client_headers: &HeaderMap,
    ) -> Result<reqwest::Response, ProxyError> {
        let client = self.client()?;
        let mut url = Url::parse(&self.upstream_url(target)).map_err(|_| ProxyError::Internal)?;
        let work = async {
            for _ in 0..=MAX_REDIRECTS {
                let mut request = client
                    .request(method.clone(), url.clone())
                    // Raw bytes: byte offsets, lengths and hashes must match the release asset.
                    .header(ACCEPT_ENCODING, "identity");
                for name in FORWARDED_REQUEST_HEADERS {
                    if let Some(value) = client_headers.get(name) {
                        if value.len() <= MAX_FORWARDED_HEADER_BYTES {
                            request = request.header(name, value);
                        }
                    }
                }
                let response = request.send().await.map_err(ProxyError::from_reqwest)?;
                if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                    return Ok(response);
                }
                let next = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|loc| url.join(loc).ok())
                    .ok_or(ProxyError::BadRedirect)?;
                if !self.redirect_allowed(&next) {
                    return Err(ProxyError::BadRedirect);
                }
                url = next;
            }
            Err(ProxyError::BadRedirect)
        };
        tokio::time::timeout(self.header_timeout, work)
            .await
            .map_err(|_| ProxyError::Timeout)?
    }

    /// Proxies one request. `HEAD` goes upstream as `HEAD`; nothing is buffered.
    pub async fn serve(&self, method: Method, target: Target, headers: &HeaderMap) -> Response {
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            let mut resp = error_response(StatusCode::SERVICE_UNAVAILABLE, "update proxy is busy");
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("5"));
            return resp;
        };
        let upstream = match self.fetch(&method, &target, headers).await {
            Ok(response) => response,
            Err(err) => return err.into_response(),
        };
        let status = upstream.status();
        match status {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED => {}
            StatusCode::NOT_FOUND => {
                return error_response(StatusCode::NOT_FOUND, "update not found")
            }
            StatusCode::RANGE_NOT_SATISFIABLE => {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = status;
                copy_headers(upstream.headers(), resp.headers_mut(), &[CONTENT_RANGE]);
                finish_headers(resp.headers_mut());
                return resp;
            }
            _ => return error_response(StatusCode::BAD_GATEWAY, "update source returned an error"),
        }

        let mut headers = HeaderMap::new();
        copy_headers(upstream.headers(), &mut headers, FORWARDED_RESPONSE_HEADERS);
        finish_headers(&mut headers);

        let body = if method == Method::HEAD || status == StatusCode::NOT_MODIFIED {
            Body::empty()
        } else {
            // The permit lives as long as the body does.
            let stream = upstream.bytes_stream().map(move |chunk| {
                let _held = &permit;
                chunk
            });
            Body::from_stream(stream)
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = headers;
        resp
    }
}

pub(crate) fn copy_headers(from: &HeaderMap, to: &mut HeaderMap, names: &[HeaderName]) {
    for name in names {
        if let Some(value) = from.get(name) {
            to.insert(name.clone(), value.clone());
        }
    }
}

/// The proxy keeps nothing: tell every cache between here and the client the same.
pub(crate) fn finish_headers(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

pub(crate) fn error_response(status: StatusCode, message: &'static str) -> Response {
    let mut resp = (status, axum::Json(serde_json::json!({ "error": message }))).into_response();
    finish_headers(resp.headers_mut());
    resp
}

#[derive(Debug)]
enum ProxyError {
    Timeout,
    Unreachable,
    BadRedirect,
    Internal,
}

impl ProxyError {
    fn from_reqwest(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            Self::Timeout
        } else {
            Self::Unreachable
        }
    }

    fn into_response(self) -> Response {
        match self {
            Self::Timeout => error_response(StatusCode::GATEWAY_TIMEOUT, "update source timed out"),
            Self::Unreachable => {
                error_response(StatusCode::BAD_GATEWAY, "update source is unreachable")
            }
            Self::BadRedirect => error_response(
                StatusCode::BAD_GATEWAY,
                "update source sent an invalid redirect",
            ),
            Self::Internal => error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "update proxy is unavailable",
            ),
        }
    }
}

pub(crate) async fn latest_manifest(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    state
        .update_proxy
        .serve(method, Target::LatestManifest, &headers)
        .await
}

pub(crate) async fn latest_signature(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    state
        .update_proxy
        .serve(method, Target::LatestSignature, &headers)
        .await
}

pub(crate) async fn versioned_asset(
    State(state): State<AppState>,
    method: Method,
    Path((tag, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    match Target::versioned(&tag, &name) {
        Some(target) => state.update_proxy.serve(method, target, &headers).await,
        None => error_response(StatusCode::NOT_FOUND, "update not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_follow_the_release_version_rule() {
        assert_eq!(tag_version("v1.6.3"), Some("1.6.3"));
        assert_eq!(tag_version("v0.0.0"), Some("0.0.0"));
        for bad in [
            "1.6.3",
            "v1.6",
            "v1.6.3.4",
            "v1.6.3-rc.1",
            "v01.6.3",
            "v1.6.3 ",
            "V1.6.3",
            "v1..3",
            "v1.6.x",
            "",
            "v",
            "v1.6.3/../x",
            "v1.6.3%2e",
            "latest",
            "v1234567890.0.0",
        ] {
            assert_eq!(tag_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_published_installers_of_the_same_version_are_targets() {
        let ok = |tag: &str, name: &str| Target::versioned(tag, name).is_some();
        assert!(ok("v1.6.3", "Dingo-1.6.3-macos-aarch64.tar.gz"));
        assert!(ok("v1.6.3", "Dingo-1.6.3-macos-x86_64.tar.gz"));
        assert!(ok("v1.6.3", "Dingo-1.6.3-windows-x86_64.zip"));
        assert!(ok("v1.6.3", "Dingo-1.6.3-macos-arm64.dmg"));
        assert!(ok("v1.6.3", "Dingo-1.6.3-windows-x64-setup.exe"));
        assert!(ok("v1.6.3", "Dingo-1.6.3-android-arm64-v8a.apk"));
        for (tag, name) in [
            ("v1.6.3", "Dingo-1.6.2-windows-x86_64.zip"),
            ("v1.6.3", "Dingo-1.6.3-windows-x86_64.zip.sig"),
            ("v1.6.3", "Dingo-1.6.2-macos-arm64.dmg"),
            ("v1.6.3", "Dingo-1.6.2-windows-x64-setup.exe"),
            ("v1.6.3", "Dingo-1.6.3-windows-x64-setup.exe.sig"),
            ("v1.6.3", "Dingo-1.6.2-android-arm64-v8a.apk"),
            ("v1.6.3", "Dingo-1.6.3-android-arm64-v8a.apk.sig"),
            ("v1.6.3", "Dingo-1.6.3-android-universal.apk"),
            ("v1.6.3", "latest.json"),
            ("v1.6.3", "../Dingo-1.6.3-windows-x86_64.zip"),
            ("v1.6.3", "Dingo-1.6.3-windows-x86_64.zip?x=1"),
            ("v1.6.3", "dingo-server-1.6.3-linux-amd64.tar.gz"),
            ("v1.6", "Dingo-1.6-windows-x86_64.zip"),
            ("latest", "Dingo-1.6.3-windows-x86_64.zip"),
            ("v1.6.3", ""),
        ] {
            assert!(!ok(tag, name), "{tag}/{name}");
        }
    }

    #[test]
    fn upstream_urls_are_built_only_from_the_fixed_release_feed() {
        let proxy = UpdateProxy::official();
        assert_eq!(
            proxy.upstream_url(&Target::LatestManifest),
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json"
        );
        assert_eq!(
            proxy.upstream_url(&Target::LatestSignature),
            "https://github.com/xvvnet/dingo/releases/latest/download/latest.json.sig"
        );
        let asset = Target::versioned("v1.6.3", "Dingo-1.6.3-windows-x86_64.zip").unwrap();
        assert_eq!(
            proxy.upstream_url(&asset),
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/Dingo-1.6.3-windows-x86_64.zip"
        );
    }

    #[test]
    fn redirects_stay_on_https_github_release_hosts() {
        let proxy = UpdateProxy::official();
        let allowed = |u: &str| proxy.redirect_allowed(&Url::parse(u).unwrap());
        assert!(allowed(
            "https://release-assets.githubusercontent.com/a?sig=1"
        ));
        assert!(allowed("https://objects.githubusercontent.com/a"));
        assert!(allowed(
            "https://github.com/xvvnet/dingo/releases/download/v1.6.3/x"
        ));
        assert!(!allowed("http://github.com/x"));
        assert!(!allowed("https://evil.example/x"));
        assert!(!allowed("https://github.com.evil.example/x"));
        assert!(!allowed("https://user:pw@github.com/x"));
        assert!(!allowed("https://127.0.0.1/x"));
        assert!(!allowed("file:///etc/passwd"));
    }
}
