use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::http::Uri;
use axum::routing::any;
use axum::Router;
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::*;
use crate::api::{build_router, AppState};
use crate::crypto::{hash_session_token, ProfileSigner};
use crate::store::{Store, SIGNING_KEY_FILENAME};

const TOKEN: &str = "resource-test-token";

#[derive(Default)]
struct Upstream {
    seen: Mutex<Vec<HeaderMap>>,
    hits: AtomicUsize,
}

fn reply(status: StatusCode, headers: &[(&'static str, &str)], body: Body) -> Response {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    for (name, value) in headers {
        resp.headers_mut().insert(*name, value.parse().unwrap());
    }
    resp
}

/// A body of unknown length: `chunks` pieces of 8 bytes, then optionally silence.
fn chunked(chunks: usize, stall: bool) -> Body {
    let head = futures_util::stream::iter(
        (0..chunks).map(|_| Ok::<_, std::io::Error>(Bytes::from_static(b"01234567"))),
    );
    if stall {
        Body::from_stream(head.chain(futures_util::stream::pending()))
    } else {
        Body::from_stream(head)
    }
}

async fn upstream(State(up): State<Arc<Upstream>>, uri: Uri, headers: HeaderMap) -> Response {
    up.hits.fetch_add(1, Ordering::SeqCst);
    up.seen.lock().unwrap().push(headers.clone());
    let to = |location: &str| reply(StatusCode::FOUND, &[("location", location)], Body::empty());
    match uri.path() {
        "/file" => reply(
            StatusCode::OK,
            &[
                ("content-type", "text/html"),
                ("set-cookie", "upstream=1"),
                ("content-length", "7"),
            ],
            Body::from("payload"),
        ),
        "/redirect" => to("/file"),
        "/loop" => to("/loop"),
        "/to-private" => to("https://10.0.0.1/secret"),
        "/to-metadata" => to("https://169.254.169.254/latest/meta-data/"),
        "/to-name" => to("https://intranet.test/"),
        "/to-http" => to("http://example.com/"),
        "/to-credentials" => to("https://user:pw@example.com/"),
        "/to-other-port" => to("http://127.0.0.1:1/"),
        "/big-range" => reply(
            StatusCode::PARTIAL_CONTENT,
            &[("content-range", "bytes 0-0/1000000")],
            Body::from("x"),
        ),
        "/chunked-big" => reply(StatusCode::OK, &[], chunked(100, false)),
        "/stall" => reply(StatusCode::OK, &[], chunked(1, true)),
        "/slow-headers" => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            reply(StatusCode::OK, &[], Body::empty())
        }
        "/unauthorized" => reply(StatusCode::UNAUTHORIZED, &[], Body::empty()),
        "/forbidden" => reply(StatusCode::FORBIDDEN, &[], Body::from("secret detail")),
        "/limited" => reply(
            StatusCode::TOO_MANY_REQUESTS,
            &[("retry-after", "60")],
            Body::empty(),
        ),
        "/unavailable" => reply(StatusCode::SERVICE_UNAVAILABLE, &[], Body::empty()),
        "/not-modified" => reply(StatusCode::NOT_MODIFIED, &[], Body::empty()),
        "/multiple-choices" => reply(StatusCode::MULTIPLE_CHOICES, &[], Body::empty()),
        "/encoded" => reply(
            StatusCode::OK,
            &[("content-encoding", "gzip")],
            Body::from("zz"),
        ),
        _ => reply(StatusCode::NOT_FOUND, &[], Body::empty()),
    }
}

struct Stack {
    proxy: String,
    origin: String,
    upstream: Arc<Upstream>,
    resources: Arc<ResourceProxy>,
    store: Store,
    http: reqwest::Client,
    _dir: TempDir,
}

impl Stack {
    fn request(&self, method: reqwest::Method, target: &str) -> reqwest::RequestBuilder {
        let query: String = url::form_urlencoded::byte_serialize(target.as_bytes()).collect();
        self.http
            .request(
                method,
                format!("{}/v1/resources/proxy?url={query}", self.proxy),
            )
            .bearer_auth(TOKEN)
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.request(reqwest::Method::GET, &format!("{}{path}", self.origin))
            .send()
            .await
            .unwrap()
    }

    /// Waits for every slot to come back.
    async fn drained(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.resources.permits.available_permits() != MAX_STREAMS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("slots released");
        assert!(self.resources.active.lock().unwrap().is_empty());
    }
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn stack_with(tune: impl FnOnce(&mut ResourceProxy)) -> Stack {
    let up = Arc::new(Upstream::default());
    let origin = serve(
        Router::new()
            .fallback(any(self::upstream))
            .with_state(up.clone()),
    )
    .await;

    let dir = TempDir::new().unwrap();
    let store = Store::open_in_dir(dir.path()).unwrap();
    let user = store.create_user("a@example.com", "password-123").unwrap();
    store
        .create_device_session(user.id, "device-1", &hash_session_token(TOKEN))
        .unwrap();
    let (signer, _) =
        ProfileSigner::load_or_create(&dir.path().join(SIGNING_KEY_FILENAME)).unwrap();

    let mut resources = ResourceProxy {
        test_origin: Some(origin),
        lookup: Arc::new(|host: String| -> LookupFuture {
            Box::pin(async move {
                Ok(match host.as_str() {
                    "mixed.test" => {
                        vec!["93.184.216.34".parse().unwrap(), Ipv4Addr::LOCALHOST.into()]
                    }
                    _ => vec![Ipv4Addr::LOCALHOST.into()],
                })
            })
        }),
        ..ResourceProxy::default()
    };
    tune(&mut resources);
    let resources = Arc::new(resources);
    let mut state = AppState::new(store.clone(), Arc::new(signer), 3600, None);
    state.resource_proxy = resources.clone();
    let proxy = serve(build_router(state)).await;

    Stack {
        proxy: format!("http://{proxy}"),
        origin: format!("http://{origin}"),
        upstream: up,
        resources,
        store,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        _dir: dir,
    }
}

async fn stack() -> Stack {
    stack_with(|_| {}).await
}

#[test]
fn only_public_addresses_are_allowed() {
    for bad in [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "100.100.100.200",
        "127.0.0.1",
        "127.9.9.9",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.192",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "168.63.129.16",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "100::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001::1",
        "2001:db8::1",
        "2002:a00:1::1",
        "3fff::1",
    ] {
        assert!(!is_public(bad.parse().unwrap()), "{bad}");
    }
    for good in [
        "1.1.1.1",
        "8.8.8.8",
        "100.128.0.1",
        "172.32.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
    ] {
        let ip: IpAddr = good.parse().unwrap();
        assert!(
            match ip {
                IpAddr::V4(ip) => is_public_v4(ip),
                IpAddr::V6(ip) => is_public_v6(ip),
            },
            "{good}"
        );
    }
    assert!(is_local_interface(Ipv4Addr::LOCALHOST.into()));
    assert!(!is_local_interface("1.1.1.1".parse().unwrap()));
}

#[tokio::test]
async fn requires_a_live_session() {
    let s = stack().await;
    let url = format!("{}/v1/resources/proxy?url={}/file", s.proxy, s.origin);
    assert_eq!(s.http.get(&url).send().await.unwrap().status(), 401);
    let wrong = s.http.get(&url).bearer_auth("nope").send().await.unwrap();
    assert_eq!(wrong.status(), 401);
    assert_eq!(s.get("/file").await.status(), 200);

    let session = s
        .store
        .authenticate_token_hash(&hash_session_token(TOKEN))
        .unwrap()
        .unwrap();
    s.store.revoke_session_by_id(session.session_id).unwrap();
    assert_eq!(s.get("/file").await.status(), 401);
    assert_eq!(s.upstream.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn streams_get_and_head_without_leaking_headers_either_way() {
    let s = stack().await;
    let resp = s
        .request(reqwest::Method::GET, &format!("{}/redirect", s.origin))
        .header("cookie", "a=b")
        .header("x-api-key", "secret")
        .header("referer", "https://private.example/")
        .header("range", "bytes=0-")
        .header("if-none-match", "\"v1\"")
        .header("if-modified-since", "Wed, 01 Jan 2025 00:00:00 GMT")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        resp.headers()["content-security-policy"],
        "default-src 'none'; sandbox"
    );
    assert!(resp.headers().get("set-cookie").is_none());
    assert_eq!(resp.text().await.unwrap(), "payload");
    for headers in s.upstream.seen.lock().unwrap().iter() {
        for name in [
            "authorization",
            "cookie",
            "x-api-key",
            "referer",
            "if-none-match",
            "if-modified-since",
        ] {
            assert!(headers.get(name).is_none(), "{name}");
        }
        assert_eq!(headers["range"], "bytes=0-");
        assert_eq!(headers["accept-encoding"], "identity");
    }

    let head = s
        .request(reqwest::Method::HEAD, &format!("{}/file", s.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()["content-length"], "7");
    assert!(head.bytes().await.unwrap().is_empty());
    s.drained().await;
}

#[tokio::test]
async fn refuses_unsafe_urls_and_addresses() {
    let s = stack().await;
    for (target, status) in [
        ("http://example.com/", 400),
        ("ftp://example.com/", 400),
        ("file:///etc/passwd", 400),
        ("/relative", 400),
        ("https://user:pw@example.com/", 400),
        ("https://user@example.com/", 400),
        ("https://127.0.0.1/", 403),
        ("https://2130706433/", 403),
        ("https://0x7f.1/", 403),
        ("https://[::1]/", 403),
        ("https://[::ffff:10.0.0.1]/", 403),
        ("https://169.254.169.254/", 403),
        ("https://intranet.test/", 403),
        ("https://mixed.test/", 403),
    ] {
        let resp = s
            .request(reqwest::Method::GET, target)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status, "{target}");
        assert!(!resp.text().await.unwrap().contains("test/"), "{target}");
    }
    for query in [
        "",
        "url=https://a.test/&url=https://b.test/",
        "url=https://a.test/&token=x",
    ] {
        let resp = s
            .http
            .get(format!("{}/v1/resources/proxy?{query}", s.proxy))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{query}");
    }
    assert_eq!(s.upstream.hits.load(Ordering::SeqCst), 0);
    s.drained().await;
}

#[tokio::test]
async fn checks_every_redirect_hop() {
    let s = stack().await;
    for (path, status) in [
        ("/to-private", 403),
        ("/to-metadata", 403),
        ("/to-name", 403),
        ("/to-http", 400),
        ("/to-credentials", 400),
        ("/to-other-port", 400),
        ("/loop", 502),
        ("/unauthorized", 502),
        ("/missing", 404),
        ("/forbidden", 403),
        ("/unavailable", 503),
        ("/not-modified", 502),
        ("/multiple-choices", 502),
        ("/encoded", 502),
    ] {
        assert_eq!(s.get(path).await.status(), status, "{path}");
    }
    let limited = s.get("/limited").await;
    assert_eq!(limited.status(), 429);
    assert_eq!(limited.headers()["retry-after"], "60");
    assert!(!s
        .get("/forbidden")
        .await
        .text()
        .await
        .unwrap()
        .contains("secret"));
    s.drained().await;
}

#[tokio::test]
async fn bounds_size() {
    let s = stack_with(|p| p.max_bytes = 6).await;
    assert_eq!(s.get("/file").await.status(), 413);
    assert_eq!(s.get("/big-range").await.status(), 413);
    let resp = s.get("/chunked-big").await;
    assert_eq!(resp.status(), 200);
    assert!(resp.bytes().await.is_err(), "must not look complete");
    s.drained().await;
}

#[tokio::test]
async fn bounds_concurrency_per_user_and_releases_on_disconnect() {
    let s = stack_with(|p| p.max_per_user = 1).await;
    let held = s.get("/stall").await;
    assert_eq!(held.status(), 200);
    let busy = s.get("/file").await;
    assert_eq!(busy.status(), 429);
    assert_eq!(busy.headers()["retry-after"], "5");
    drop(held);
    s.drained().await;
    assert_eq!(s.get("/file").await.status(), 200);
}

#[tokio::test]
async fn bounds_concurrency_server_wide() {
    let s = stack_with(|p| p.permits = Arc::new(Semaphore::new(0))).await;
    assert_eq!(s.get("/file").await.status(), 503);
}

#[tokio::test]
async fn bounds_time() {
    let s = stack_with(|p| p.header_timeout = Duration::from_millis(100)).await;
    assert_eq!(s.get("/slow-headers").await.status(), 504);

    let idle = stack_with(|p| p.idle_timeout = Duration::from_millis(100)).await;
    assert!(idle.get("/stall").await.bytes().await.is_err());
    idle.drained().await;

    // The total limit frees the slot even while the client reads nothing.
    let total = stack_with(|p| p.transfer_timeout = Duration::from_millis(100)).await;
    let unread = total.get("/stall").await;
    total.drained().await;
    assert!(unread.bytes().await.is_err());
}
