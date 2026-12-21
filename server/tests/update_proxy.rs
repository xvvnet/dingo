//! The update reverse proxy against a stand-in for GitHub's release downloads.
//!
//! The stand-in runs on loopback; the proxy under test is the real router served over TCP so that
//! streaming, HEAD and timeouts behave as they do for a client.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use dingo_server::api::{build_router, AppState};
use dingo_server::crypto::ProfileSigner;
use dingo_server::store::{Store, SIGNING_KEY_FILENAME};
use dingo_server::updates::UpdateProxy;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// `latest.json` exactly as the release publishes it: odd whitespace and no trailing newline, so
/// any re-serialisation would change the bytes the signature covers.
const MANIFEST: &[u8] =
    b"{ \"id\":\"net.xvv.dingo\",\n \"version\" : \"1.6.3\",  \"platforms\":{} }";
const SIGNATURE: &[u8] = b"untrusted comment: signature\nRWQ-not-a-real-signature\n";
const PACKAGE: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const WINDOWS_ZIP: &str = "Dingo-1.6.3-windows-x86_64.zip";
const MAC_TAR: &str = "Dingo-1.6.3-macos-aarch64.tar.gz";
const MAC_DMG: &str = "Dingo-1.6.3-macos-arm64.dmg";
const WINDOWS_SETUP: &str = "Dingo-1.6.3-windows-x64-setup.exe";
const ANDROID_APK: &str = "Dingo-1.6.3-android-arm64-v8a.apk";

#[derive(Default)]
struct Upstream {
    /// Every request the stand-in saw: method, path and headers.
    seen: Mutex<Vec<(Method, String, HeaderMap)>>,
    hits: AtomicUsize,
    /// The streaming test parks the second half of the body until released.
    release: Notify,
}

impl Upstream {
    fn requests_to(&self, path: &str) -> Vec<(Method, HeaderMap)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p, _)| p == path)
            .map(|(m, _, h)| (m.clone(), h.clone()))
            .collect()
    }
}

fn plain(status: StatusCode, headers: &[(&str, &str)], body: Vec<u8>) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    for (k, v) in headers {
        resp.headers_mut().insert(
            header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    resp
}

fn redirect(to: &str) -> Response {
    plain(StatusCode::FOUND, &[("location", to)], Vec::new())
}

async fn upstream_handler(
    State(up): State<Arc<Upstream>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    up.hits.fetch_add(1, Ordering::SeqCst);
    let path = uri.path().to_owned();
    up.seen
        .lock()
        .unwrap()
        .push((method.clone(), path.clone(), headers.clone()));
    let addr = headers
        .get(header::HOST)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let base = "/xvvnet/dingo/releases";
    match path.as_str() {
        p if p == format!("{base}/latest/download/latest.json") => plain(
            StatusCode::OK,
            &[("content-type", "application/json"), ("etag", "\"m1\"")],
            MANIFEST.to_vec(),
        ),
        p if p == format!("{base}/latest/download/latest.json.sig") => plain(
            StatusCode::OK,
            &[("content-type", "application/octet-stream")],
            SIGNATURE.to_vec(),
        ),
        // Like GitHub: the asset URL redirects to a CDN URL that serves the bytes.
        p if p == format!("{base}/download/v1.6.3/{WINDOWS_ZIP}") => {
            redirect(&format!("http://{addr}/cdn/package"))
        }
        p if p == format!("{base}/download/v1.6.3/{MAC_TAR}") => redirect("/cdn/package"),
        p if p == format!("{base}/download/v1.6.3/{MAC_DMG}") => redirect("/cdn/package"),
        p if p == format!("{base}/download/v1.6.3/{WINDOWS_SETUP}") => redirect("/cdn/package"),
        p if p == format!("{base}/download/v1.6.3/{ANDROID_APK}") => redirect("/cdn/package"),
        "/cdn/package" => package(&method, &headers),
        // Streams half the body, then waits for the test to release the rest.
        p if p == format!("{base}/download/v1.7.0/Dingo-1.7.0-windows-x86_64.zip") => {
            let stream = futures_util::stream::unfold(0u8, move |step| {
                let up = up.clone();
                async move {
                    match step {
                        0 => Some((
                            Ok::<_, std::io::Error>(Bytes::from_static(b"first-half|")),
                            1,
                        )),
                        1 => {
                            up.release.notified().await;
                            Some((Ok(Bytes::from_static(b"second-half")), 2))
                        }
                        _ => None,
                    }
                }
            });
            Response::new(Body::from_stream(stream))
        }
        // A server that never answers in time.
        p if p == format!("{base}/download/v1.8.0/Dingo-1.8.0-windows-x86_64.zip") => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            plain(StatusCode::OK, &[], b"late".to_vec())
        }
        // A server that redirects off the allowed hosts.
        p if p == format!("{base}/download/v1.9.0/Dingo-1.9.0-windows-x86_64.zip") => {
            redirect("https://evil.example/Dingo.zip")
        }
        p if p == format!("{base}/download/v1.9.1/Dingo-1.9.1-windows-x86_64.zip") => {
            // Plain HTTP to a host that is not on the redirect list (`localhost` vs `127.0.0.1`).
            let port = addr.rsplit(':').next().unwrap();
            redirect(&format!("http://localhost:{port}/cdn/package"))
        }
        p if p == format!("{base}/download/v2.0.0/Dingo-2.0.0-windows-x86_64.zip") => plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            &[],
            b"<html>boom</html>".to_vec(),
        ),
        p if p == format!("{base}/download/v2.0.1/Dingo-2.0.1-windows-x86_64.zip") => {
            plain(StatusCode::FORBIDDEN, &[], b"rate limited".to_vec())
        }
        _ => plain(
            StatusCode::NOT_FOUND,
            &[],
            b"<html>not found</html>".to_vec(),
        ),
    }
}

/// The CDN: ranges, validators and HEAD, like GitHub's asset host.
fn package(method: &Method, headers: &HeaderMap) -> Response {
    let common = [
        ("etag", "\"pkg1\""),
        ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
        ("accept-ranges", "bytes"),
        ("content-type", "application/octet-stream"),
    ];
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some("\"pkg1\"")
    {
        return plain(StatusCode::NOT_MODIFIED, &common[..2], Vec::new());
    }
    let total = PACKAGE.len();
    if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        let spec = range.strip_prefix("bytes=").unwrap_or("");
        let (start, end) = spec.split_once('-').unwrap_or(("", ""));
        let start: usize = start.parse().unwrap_or(usize::MAX);
        if start >= total {
            return plain(
                StatusCode::RANGE_NOT_SATISFIABLE,
                &[("content-range", &format!("bytes */{total}"))],
                Vec::new(),
            );
        }
        let end: usize = end.parse().unwrap_or(total - 1).min(total - 1);
        let slice = PACKAGE[start..=end].to_vec();
        let content_range = format!("bytes {start}-{end}/{total}");
        let len = slice.len().to_string();
        let mut resp = plain(
            StatusCode::PARTIAL_CONTENT,
            &[("content-range", &content_range), ("content-length", &len)],
            if *method == Method::HEAD {
                Vec::new()
            } else {
                slice
            },
        );
        for (k, v) in common {
            resp.headers_mut().insert(k, v.parse().unwrap());
        }
        return resp;
    }
    let len = total.to_string();
    let mut resp = plain(
        StatusCode::OK,
        &[("content-length", &len)],
        if *method == Method::HEAD {
            Vec::new()
        } else {
            PACKAGE.to_vec()
        },
    );
    for (k, v) in common {
        resp.headers_mut().insert(k, v.parse().unwrap());
    }
    resp
}

struct Stack {
    proxy: String,
    upstream: Arc<Upstream>,
    http: reqwest::Client,
    _dir: TempDir,
}

impl Stack {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.proxy)
    }
}

async fn stack_with(tune: impl FnOnce(UpdateProxy) -> UpdateProxy) -> Stack {
    let upstream = Arc::new(Upstream::default());
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr: SocketAddr = up_listener.local_addr().unwrap();
    let up_app = Router::new()
        .fallback(any(upstream_handler))
        .with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(up_listener, up_app).await.unwrap() });

    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let (signer, _) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).unwrap();
    let proxy = tune(UpdateProxy::with_upstream(
        &format!("http://{up_addr}/xvvnet/dingo/releases"),
        &["127.0.0.1"],
    ));
    let state =
        AppState::new(store, Arc::new(signer), 3600, None).with_update_proxy(Arc::new(proxy));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    Stack {
        proxy: format!("http://{addr}"),
        upstream,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        _dir: dir,
    }
}

async fn stack() -> Stack {
    stack_with(|p| p).await
}

#[tokio::test]
async fn manifest_and_signature_are_forwarded_byte_for_byte() {
    let s = stack().await;
    let manifest = s
        .http
        .get(s.url("/v1/updates/latest.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest.status(), 200);
    assert_eq!(manifest.headers()["content-type"], "application/json");
    assert_eq!(manifest.headers()["etag"], "\"m1\"");
    assert_eq!(manifest.headers()["cache-control"], "no-store");
    assert_eq!(manifest.bytes().await.unwrap().as_ref(), MANIFEST);

    let sig = s
        .http
        .get(s.url("/v1/updates/latest.json.sig"))
        .send()
        .await
        .unwrap();
    assert_eq!(sig.status(), 200);
    assert_eq!(sig.bytes().await.unwrap().as_ref(), SIGNATURE);
}

#[tokio::test]
async fn upstream_sees_no_client_credentials_and_raw_encoding() {
    let s = stack().await;
    let resp = s
        .http
        .get(s.url("/v1/updates/latest.json"))
        .header("authorization", "Bearer secret-token")
        .header("cookie", "session=secret")
        .header("accept-encoding", "gzip, br")
        .header("if-none-match", "\"zzz\"")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = s
        .upstream
        .requests_to("/xvvnet/dingo/releases/latest/download/latest.json");
    assert_eq!(seen.len(), 1);
    let headers = &seen[0].1;
    assert!(headers.get("authorization").is_none());
    assert!(headers.get("cookie").is_none());
    assert_eq!(headers["accept-encoding"], "identity");
    assert_eq!(headers["if-none-match"], "\"zzz\"");
}

#[tokio::test]
async fn asset_redirect_is_followed_and_validators_come_back() {
    let s = stack().await;
    let resp = s
        .http
        .get(s.url(&format!("/v1/updates/v1.6.3/{WINDOWS_ZIP}")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers().clone();
    assert_eq!(h["etag"], "\"pkg1\"");
    assert_eq!(h["last-modified"], "Wed, 01 Jan 2025 00:00:00 GMT");
    assert_eq!(h["accept-ranges"], "bytes");
    assert_eq!(h["content-type"], "application/octet-stream");
    assert_eq!(h["content-length"], PACKAGE.len().to_string());
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), PACKAGE);

    // A relative `Location` resolves against the upstream URL, not the proxy's.
    let resp = s
        .http
        .get(s.url(&format!("/v1/updates/v1.6.3/{MAC_TAR}")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), PACKAGE);
}

#[tokio::test]
async fn installers_of_the_same_version_are_served_like_the_update_archives() {
    let s = stack().await;
    for name in [MAC_DMG, WINDOWS_SETUP, ANDROID_APK] {
        let resp = s
            .http
            .get(s.url(&format!("/v1/updates/v1.6.3/{name}")))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{name}");
        assert_eq!(resp.bytes().await.unwrap().as_ref(), PACKAGE, "{name}");
    }
}

#[tokio::test]
async fn range_requests_return_206_with_content_range() {
    let s = stack().await;
    let url = s.url(&format!("/v1/updates/v1.6.3/{WINDOWS_ZIP}"));
    let resp = s
        .http
        .get(&url)
        .header("range", "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes 10-19/{}", PACKAGE.len())
    );
    assert_eq!(resp.headers()["content-length"], "10");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &PACKAGE[10..20]);

    // Resuming: open-ended range.
    let resp = s
        .http
        .get(&url)
        .header("range", "bytes=30-")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &PACKAGE[30..]);

    // Past the end: 416 and where the end is.
    let resp = s
        .http
        .get(&url)
        .header("range", "bytes=999-")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 416);
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes */{}", PACKAGE.len())
    );
}

#[tokio::test]
async fn conditional_requests_return_304_without_a_body() {
    let s = stack().await;
    let url = s.url(&format!("/v1/updates/v1.6.3/{WINDOWS_ZIP}"));
    let resp = s
        .http
        .get(&url)
        .header("if-none-match", "\"pkg1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 304);
    assert_eq!(resp.headers()["etag"], "\"pkg1\"");
    assert!(resp.bytes().await.unwrap().is_empty());
    // A different validator gets the file.
    let resp = s
        .http
        .get(&url)
        .header("if-none-match", "\"other\"")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn head_goes_upstream_as_head_and_returns_headers_only() {
    let s = stack().await;
    let resp = s
        .http
        .head(s.url(&format!("/v1/updates/v1.6.3/{WINDOWS_ZIP}")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-length"], PACKAGE.len().to_string());
    assert_eq!(resp.headers()["etag"], "\"pkg1\"");
    assert_eq!(resp.headers()["accept-ranges"], "bytes");
    assert!(resp.bytes().await.unwrap().is_empty());
    let cdn = s.upstream.requests_to("/cdn/package");
    assert_eq!(cdn.len(), 1);
    assert_eq!(cdn[0].0, Method::HEAD);

    let resp = s
        .http
        .head(s.url("/v1/updates/latest.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-length"], MANIFEST.len().to_string());
}

#[tokio::test]
async fn bodies_stream_through_without_being_buffered() {
    let s = stack().await;
    let mut resp = s
        .http
        .get(s.url("/v1/updates/v1.7.0/Dingo-1.7.0-windows-x86_64.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // The first piece reaches the client while the upstream is still waiting to send the rest.
    let first = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("first chunk before the upstream finished")
        .unwrap()
        .unwrap();
    assert_eq!(first.as_ref(), b"first-half|");
    s.upstream.release.notify_one();
    let mut rest = Vec::new();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        rest.extend_from_slice(&chunk);
    }
    assert_eq!(rest, b"second-half");
}

#[tokio::test]
async fn anything_but_a_published_release_asset_is_refused_before_any_upstream_request() {
    let s = stack().await;
    for path in [
        "/v1/updates/v1.6.3/latest.json",
        "/v1/updates/v1.6.3/Dingo-1.6.2-windows-x86_64.zip",
        "/v1.6.3/Dingo-1.6.3-windows-x86_64.zip",
        "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip.sig",
        "/v1/updates/v1.6.3/Dingo-1.6.2-macos-arm64.dmg",
        "/v1/updates/v1.6.3/Dingo-1.6.2-windows-x64-setup.exe",
        "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x64-setup.exe.sig",
        "/v1/updates/v1.6.3/Dingo-1.6.2-android-arm64-v8a.apk",
        "/v1/updates/v1.6.3/Dingo-1.6.3-android-arm64-v8a.apk.sig",
        "/v1/updates/v1.6.3/Dingo-1.6.3-android-universal.apk",
        "/v1/updates/v1.6.3/Dingo-1.6.3-macos-arm64.dmg.sha256",
        "/v1/updates/v1.6.3/%2e%2e%2fDingo-1.6.3-windows-x86_64.zip",
        "/v1/updates/v1.6.3/..%2f..%2f..%2fsecret",
        "/v1/updates/v1.6.3%2f..%2f..%2fv1.0.0/Dingo-1.0.0-windows-x86_64.zip",
        "/v1/updates/https%3A%2F%2Fevil.example/x",
        "/v1/updates/evil.example/Dingo-1.6.3-windows-x86_64.zip",
        "/v1/updates/latest/Dingo-1.6.3-windows-x86_64.zip",
        "/v1/updates/v1.6/Dingo-1.6-windows-x86_64.zip",
        "/v1/updates/v1.6.3-rc.1/Dingo-1.6.3-rc.1-windows-x86_64.zip",
        "/v1/updates/v1.6.3/Dingo-1.6.3-windows-x86_64.zip%00",
        "/v1/updates/v1.6.3/a/b",
        "/v1/updates/latest.json/extra",
        "/v1/updates",
        "/v1/updates/",
    ] {
        let resp = s.http.get(s.url(path)).send().await.unwrap();
        assert!(
            resp.status() == 404 || resp.status() == 400,
            "{path} -> {}",
            resp.status()
        );
    }
    // The caller cannot name a URL in the query either: it is simply never used.
    let resp = s
        .http
        .get(s.url("/v1/updates/latest.json?url=https://evil.example/x&token=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), MANIFEST);
    let seen = s.upstream.seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        1,
        "only the manifest request went upstream: {seen:?}"
    );
    assert!(seen[0].1.ends_with("/latest/download/latest.json"));
    assert!(!seen[0].1.contains("evil"));
}

#[tokio::test]
async fn only_get_and_head_are_served() {
    let s = stack().await;
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        let resp = s
            .http
            .request(method, s.url("/v1/updates/latest.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 405);
    }
    assert_eq!(s.upstream.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upstream_errors_become_clean_gateway_errors() {
    let s = stack().await;
    // A missing release is a plain 404 (not the upstream's HTML page).
    let resp = s
        .http
        .get(s.url("/v1/updates/v3.0.0/Dingo-3.0.0-windows-x86_64.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert!(!resp.text().await.unwrap().contains("<html>"));
    // 5xx and other refusals are 502, never the upstream's body.
    for path in [
        "/v1/updates/v2.0.0/Dingo-2.0.0-windows-x86_64.zip",
        "/v1/updates/v2.0.1/Dingo-2.0.1-windows-x86_64.zip",
    ] {
        let resp = s.http.get(s.url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 502, "{path}");
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("boom") && !body.contains("rate limited"),
            "{body}"
        );
    }
}

#[tokio::test]
async fn redirects_off_the_allowed_hosts_are_not_followed() {
    let s = stack().await;
    for path in [
        "/v1/updates/v1.9.0/Dingo-1.9.0-windows-x86_64.zip",
        "/v1/updates/v1.9.1/Dingo-1.9.1-windows-x86_64.zip",
    ] {
        let resp = s.http.get(s.url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 502, "{path}");
    }
    // The forbidden hop was never requested.
    assert!(s.upstream.requests_to("/cdn/package").is_empty());
}

#[tokio::test]
async fn a_silent_upstream_times_out_as_504() {
    let s =
        stack_with(|p| p.with_timeouts(Duration::from_millis(300), Duration::from_secs(30))).await;
    let started = std::time::Instant::now();
    let resp = s
        .http
        .get(s.url("/v1/updates/v1.8.0/Dingo-1.8.0-windows-x86_64.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 504);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn an_unreachable_upstream_is_502() {
    let s = stack().await;
    // Rebuild a proxy aimed at a port nothing listens on.
    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let (signer, _) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).unwrap();
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let state = AppState::new(store, Arc::new(signer), 3600, None).with_update_proxy(Arc::new(
        UpdateProxy::with_upstream(
            &format!("http://{dead_addr}/xvvnet/dingo/releases"),
            &["127.0.0.1"],
        ),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let resp = s
        .http
        .get(format!("http://{addr}/v1/updates/latest.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn too_many_concurrent_transfers_are_told_to_retry() {
    let s = stack_with(|p| p.with_max_streams(1)).await;
    // The first transfer stays open (its body is parked upstream).
    let mut held = s
        .http
        .get(s.url("/v1/updates/v1.7.0/Dingo-1.7.0-windows-x86_64.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), 200);
    let first = held.chunk().await.unwrap().unwrap();
    assert_eq!(first.as_ref(), b"first-half|");

    let resp = s
        .http
        .get(s.url("/v1/updates/latest.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "5");

    // Finishing the transfer frees the slot.
    s.upstream.release.notify_one();
    while held.chunk().await.unwrap().is_some() {}
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = s
        .http
        .get(s.url("/v1/updates/latest.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}
