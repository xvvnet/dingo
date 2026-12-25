//! Authenticated streaming proxy for public HTTPS resources.
//!
//! `GET|HEAD /v1/resources/proxy?url=<percent-encoded absolute URL>`
//!
//! Success is `200` (or `206` for a `Range` request) with the resource's bytes, unencoded. The
//! proxy never answers `3xx`: redirects are followed here. A failing source keeps its `4xx`/`5xx`
//! status, except `401`/`407`, which would read as the client's own session failing and become
//! `502`. Error bodies are fixed text.
//!
//! The caller chooses the URL, so this is built against server-side request forgery:
//!
//! - A live client session is required (the same bearer check, including revocation, as the rest of
//!   the client API). Revocation is checked when a request starts.
//! - HTTPS only, without URL credentials, on every hop. Redirects are followed here and each
//!   target is checked again.
//! - Only public unicast addresses are reachable. Names are resolved by [`PublicResolver`], which
//!   is the resolver the connector itself uses, so the addresses checked are the addresses
//!   connected to; IP literals are checked on the URL. System proxy settings are ignored, since a
//!   proxy would resolve names out of our sight.
//! - Only `Range` and `If-Range` go upstream; no credentials, cookies or custom headers. Validators
//!   (`If-None-Match`, ...) are not forwarded, as they would invite a `304`.
//! - Size, concurrency (server-wide and per user) and time are bounded. A client that stops reading
//!   has its connection reset (see [`crate::connection`]), and a slot stays taken until the response
//!   has left the server or the connection is gone. Bodies are streamed, never stored or cached.
//! - Nothing here logs, and no error message carries the requested URL.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{
    ACCEPT_ENCODING, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_SECURITY_POLICY, IF_RANGE, LOCATION, RANGE, RETRY_AFTER,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use futures_util::StreamExt;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use url::{Host, Url};

use crate::connection::{BodyGuard, Connection};
use crate::updates::{
    copy_headers, error_response, finish_headers, FORWARDED_RESPONSE_HEADERS,
    MAX_FORWARDED_HEADER_BYTES,
};

/// Largest resource served (also applied to the full size named by a `Content-Range`).
pub const MAX_RESOURCE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_STREAMS: usize = 32;
pub const MAX_STREAMS_PER_USER: usize = 8;
const MAX_URL_BYTES: usize = 8 * 1024;
const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed to get response headers, across DNS, connects and redirects.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// A transfer in which either side makes no progress for this long is cut off.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a body transfer may take altogether.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(10 * 60);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type LookupFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;
type Lookup = Arc<dyn Fn(String) -> LookupFuture + Send + Sync>;

fn system_lookup(host: String) -> LookupFuture {
    Box::pin(async move {
        let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
        Ok(found.map(|addr| addr.ip()).collect())
    })
}

/// Whether `ip` is a public unicast address that is not one of this machine's own.
fn is_public(ip: IpAddr) -> bool {
    let allowed = match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    };
    allowed && !is_local_interface(ip)
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224 // multicast, reserved, broadcast
        || (a == 100 && (64..128).contains(&b)) // shared space, incl. 100.100.100.200 metadata
        || (a == 169 && b == 254) // link local, incl. 169.254.169.254 metadata
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || ip == Ipv4Addr::new(168, 63, 129, 16)) // Azure platform endpoint
}

/// Allow-list: global unicast `2000::/3` minus its special-purpose blocks. Everything outside it
/// (loopback, unique local, link local, multicast, IPv4-mapped, NAT64, ...) is refused.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    (a & 0xe000) == 0x2000
        && !((a == 0x2001 && b < 0x0200) // IETF assignments, incl. Teredo
            || (a == 0x2001 && b == 0x0db8)
            || a == 0x2002 // 6to4 embeds an IPv4 address
            || a == 0x3ffe
            || (a == 0x3fff && b < 0x1000))
}

/// A connection to one of our own addresses would skip the host firewall. The kernel picks the
/// destination itself as the source address exactly when it is local; no packet is sent.
fn is_local_interface(ip: IpAddr) -> bool {
    let bind: SocketAddr = match ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    UdpSocket::bind(bind)
        .and_then(|socket| {
            socket.connect((ip, 443))?;
            socket.local_addr()
        })
        .is_ok_and(|local| local.ip() == ip)
}

#[derive(Debug)]
struct Forbidden;

impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("address is not public")
    }
}

impl std::error::Error for Forbidden {}

/// Refuses a name if any of its addresses is not public.
struct PublicResolver(Lookup);

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let lookup = (self.0)(name.as_str().to_owned());
        Box::pin(async move {
            let ips = lookup.await?;
            if ips.iter().any(|ip| !is_public(*ip)) {
                return Err(BoxError::from(Forbidden));
            }
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| (ip, 0).into()).collect();
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

enum ResourceError {
    BadUrl,
    Forbidden,
    BadRedirect,
    Timeout,
    Unreachable,
    Internal,
}

impl ResourceError {
    fn from_reqwest(err: reqwest::Error) -> Self {
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            if cause.is::<Forbidden>() {
                return Self::Forbidden;
            }
            source = cause.source();
        }
        if err.is_timeout() {
            Self::Timeout
        } else {
            Self::Unreachable
        }
    }

    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadUrl => (StatusCode::BAD_REQUEST, "invalid resource URL"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "resource address is not allowed"),
            Self::BadRedirect => (StatusCode::BAD_GATEWAY, "resource sent an invalid redirect"),
            Self::Timeout => (StatusCode::GATEWAY_TIMEOUT, "resource timed out"),
            Self::Unreachable => (StatusCode::BAD_GATEWAY, "resource is unreachable"),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "resource proxy is unavailable",
            ),
        };
        error_response(status, message)
    }
}

/// Holds one user's share and one server-wide slot until dropped.
struct Slot {
    _permit: OwnedSemaphorePermit,
    active: Arc<Mutex<HashMap<i64, usize>>>,
    user_id: i64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = active.get_mut(&self.user_id) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.user_id);
            }
        }
    }
}

pub struct ResourceProxy {
    max_bytes: u64,
    max_per_user: usize,
    header_timeout: Duration,
    idle_timeout: Duration,
    transfer_timeout: Duration,
    permits: Arc<Semaphore>,
    active: Arc<Mutex<HashMap<i64, usize>>>,
    lookup: Lookup,
    /// The one socket address tests may reach over plain HTTP; always `None` outside them.
    test_origin: Option<SocketAddr>,
    client: OnceLock<Result<reqwest::Client, ()>>,
}

impl Default for ResourceProxy {
    fn default() -> Self {
        Self {
            max_bytes: MAX_RESOURCE_BYTES,
            max_per_user: MAX_STREAMS_PER_USER,
            header_timeout: HEADER_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
            transfer_timeout: TRANSFER_TIMEOUT,
            permits: Arc::new(Semaphore::new(MAX_STREAMS)),
            active: Arc::default(),
            lookup: Arc::new(system_lookup),
            test_origin: None,
            client: OnceLock::new(),
        }
    }
}

impl ResourceProxy {
    fn client(&self) -> Result<&reqwest::Client, ResourceError> {
        self.client
            .get_or_init(|| {
                reqwest::Client::builder()
                    .no_proxy()
                    .dns_resolver(Arc::new(PublicResolver(self.lookup.clone())))
                    .redirect(reqwest::redirect::Policy::none())
                    .referer(false)
                    // Every request connects, and so resolves and checks, afresh.
                    .pool_max_idle_per_host(0)
                    .connect_timeout(CONNECT_TIMEOUT)
                    .read_timeout(self.idle_timeout)
                    .user_agent(concat!("dingo-server/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .map_err(|_| ())
            })
            .as_ref()
            .map_err(|_| ResourceError::Internal)
    }

    fn is_test_origin(&self, url: &Url) -> bool {
        self.test_origin.is_some_and(|origin| {
            url.host_str() == Some(origin.ip().to_string().as_str())
                && url.port_or_known_default() == Some(origin.port())
        })
    }

    /// Applied to the requested URL and to every redirect target.
    fn check_url(&self, url: &Url) -> Result<(), ResourceError> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ResourceError::BadUrl);
        }
        if self.is_test_origin(url) {
            return Ok(());
        }
        if url.scheme() != "https" || url.port() == Some(0) {
            return Err(ResourceError::BadUrl);
        }
        let ip = match url.host() {
            // Checked by the resolver when connecting.
            Some(Host::Domain(_)) => return Ok(()),
            Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
            None => return Err(ResourceError::BadUrl),
        };
        if is_public(ip) {
            Ok(())
        } else {
            Err(ResourceError::Forbidden)
        }
    }

    /// The query must be exactly one `url` parameter.
    fn parse_query(query: Option<&str>) -> Option<Url> {
        let query = query.filter(|q| q.len() <= 3 * MAX_URL_BYTES)?;
        let mut pairs = url::form_urlencoded::parse(query.as_bytes());
        let (key, value) = pairs.next()?;
        if key != "url" || value.len() > MAX_URL_BYTES || pairs.next().is_some() {
            return None;
        }
        let mut url = Url::parse(&value).ok()?;
        url.set_fragment(None);
        Some(url)
    }

    fn acquire(&self, user_id: i64) -> Result<Slot, StatusCode> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if active.get(&user_id).copied().unwrap_or(0) >= self.max_per_user {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        *active.entry(user_id).or_insert(0) += 1;
        Ok(Slot {
            _permit: permit,
            active: self.active.clone(),
            user_id,
        })
    }

    async fn fetch(
        &self,
        method: &Method,
        mut url: Url,
        client_headers: &HeaderMap,
    ) -> Result<reqwest::Response, ResourceError> {
        let client = self.client()?;
        for _ in 0..=MAX_REDIRECTS {
            self.check_url(&url)?;
            let mut request = client
                .request(method.clone(), url.clone())
                .header(ACCEPT_ENCODING, "identity");
            for name in [RANGE, IF_RANGE] {
                if let Some(value) = client_headers.get(&name) {
                    if value.len() <= MAX_FORWARDED_HEADER_BYTES {
                        request = request.header(name, value);
                    }
                }
            }
            let response = request.send().await.map_err(ResourceError::from_reqwest)?;
            // Second line of defence behind the resolver and `check_url`.
            if !self.is_test_origin(&url)
                && !response.remote_addr().is_some_and(|a| is_public(a.ip()))
            {
                return Err(ResourceError::Forbidden);
            }
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            url = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|location| url.join(location).ok())
                .ok_or(ResourceError::BadRedirect)?;
            url.set_fragment(None);
        }
        Err(ResourceError::BadRedirect)
    }

    fn too_large(&self, response: &reqwest::Response) -> bool {
        let number = |v: &str| v.parse::<u64>().ok();
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|v: &HeaderValue| v.to_str().ok())
        };
        let length = header(CONTENT_LENGTH).and_then(number);
        let full = header(CONTENT_RANGE)
            .filter(|_| response.status() == StatusCode::PARTIAL_CONTENT)
            .and_then(|v| v.rsplit_once('/'))
            .and_then(|(_, total)| number(total));
        length.max(full).is_some_and(|size| size > self.max_bytes)
    }

    /// Pumps the upstream body in its own task. Anything but a complete transfer ends the body in
    /// an error, so a truncated resource cannot pass for a whole one. A client that is not reading
    /// is the connection's to deal with: it holds `slot` and watches the socket.
    fn stream(&self, upstream: reqwest::Response, connection: &Connection, slot: Slot) -> Body {
        let (tx, rx) = mpsc::channel::<Option<Bytes>>(1);
        let (max, idle) = (self.max_bytes, self.idle_timeout);
        let deadline = Instant::now() + self.transfer_timeout;
        let guard: BodyGuard = connection.hold(slot, idle, deadline);
        tokio::spawn(async move {
            let transfer = async {
                let mut chunks = upstream.bytes_stream();
                let mut total = 0u64;
                loop {
                    let next = tokio::select! {
                        _ = tx.closed() => return,
                        next = tokio::time::timeout(idle, chunks.next()) => next,
                    };
                    let item = match next {
                        Ok(Some(Ok(chunk))) => {
                            total += chunk.len() as u64;
                            if total > max {
                                return;
                            }
                            Some(chunk)
                        }
                        Ok(None) => None,
                        _ => return,
                    };
                    let done = item.is_none();
                    if tx.send(item).await.is_err() || done {
                        return;
                    }
                }
            };
            let _ = tokio::time::timeout_at(deadline, transfer).await;
        });
        Body::from_stream(futures_util::stream::unfold(
            Some((rx, guard)),
            |state| async {
                let (mut rx, guard) = state?;
                match rx.recv().await {
                    Some(Some(chunk)) => Some((Ok(chunk), Some((rx, guard)))),
                    Some(None) => None,
                    None => Some((Err(std::io::Error::other("transfer aborted")), None)),
                }
            },
        ))
    }

    /// Proxies one request for an already authenticated user.
    pub(crate) async fn serve(
        &self,
        connection: &Connection,
        user_id: i64,
        method: Method,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Response {
        let Some(url) = Self::parse_query(query) else {
            return ResourceError::BadUrl.into_response();
        };
        let slot = match self.acquire(user_id) {
            Ok(slot) => slot,
            Err(status) => {
                let mut resp = error_response(status, "resource proxy is busy");
                resp.headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from_static("5"));
                return resp;
            }
        };
        let fetched =
            tokio::time::timeout(self.header_timeout, self.fetch(&method, url, headers)).await;
        let upstream = match fetched {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => return err.into_response(),
            Err(_) => return ResourceError::Timeout.into_response(),
        };
        let status = upstream.status();
        match status {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => {}
            _ => return source_failure(status, upstream.headers()),
        }
        // We asked for `identity`; anything else would reach the client as the wrong bytes.
        if upstream
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return error_response(StatusCode::BAD_GATEWAY, "resource sent an encoded body");
        }
        if self.too_large(&upstream) {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "resource is too large");
        }

        let mut out = HeaderMap::new();
        copy_headers(upstream.headers(), &mut out, FORWARDED_RESPONSE_HEADERS);
        copy_headers(upstream.headers(), &mut out, &[CONTENT_DISPOSITION]);
        finish_headers(&mut out);
        // Third-party content must not act with this server's origin.
        out.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        let body = if method == Method::HEAD {
            // Of unknown size: an empty body would be announced as `Content-Length: 0` when the
            // source named no length.
            Body::from_stream(futures_util::stream::empty::<std::io::Result<Bytes>>())
        } else {
            self.stream(upstream, connection, slot)
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = out;
        resp
    }
}

/// The answer for a source that did not return the resource.
fn source_failure(status: StatusCode, upstream: &HeaderMap) -> Response {
    let passed_on = (status.is_client_error() || status.is_server_error())
        && !matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
    let status_out = if passed_on {
        status
    } else {
        StatusCode::BAD_GATEWAY
    };
    let mut resp = error_response(status_out, "resource returned an error");
    if passed_on {
        copy_headers(upstream, resp.headers_mut(), &[CONTENT_RANGE, RETRY_AFTER]);
    }
    resp
}

#[cfg(test)]
mod tests;
