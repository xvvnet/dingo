//! Fixed diagnostics that run inside the user's running engine.
//!
//! One source for every platform: `crates/dingo-engine` (Windows, Android) includes this file
//! as a module, and the Apple engine builds copy it next to `dingo_diagnostics.rs`. It
//! must therefore compile as both the 2021 and the 2024 edition.
//!
//! What a request can choose is a kind and the name of a node in the running configuration.
//! Targets are constants: a request never carries an address, a URL or a command, and an
//! unknown field is an error.
//!
//! Probes leave routing alone:
//! - nothing is recorded in a node's health, and no group is dialled. A `dialer-proxy` front
//!   or a relay is resolved by peeking, then the leaves are dialled as a private chain, because
//!   a failed dial through a group counts against its members;
//! - one active probe runs at a time, on the engine's runtime, never under a host lock.
//!   `health` only reads what the engine recorded, so it neither takes nor waits for that
//!   slot;
//! - every step has a deadline, and [`cancel`] ends a running probe when the engine stops.
//!
//! A value that was not measured is left out, and `reason` says why.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::{FutureExt, StreamExt};
use meow_common::{AdapterType, ConnType, MeowError, Metadata, Network, Proxy, ProxyAdapter};
use meow_proxy::RelayGroup;
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::{Stream, Transport};
use meow_tunnel::tunnel::RouteTable;
use meow_tunnel::Tunnel;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

const LATENCY_TARGET: Target = Target {
    host: "www.gstatic.com",
    port: 443,
    path: "/generate_204",
    status: 204,
};
const DOWNLOAD_TARGET: Target = Target {
    host: "speed.cloudflare.com",
    port: 443,
    path: "/__down?bytes=5000000",
    status: 200,
};
/// Looked up as NS: address queries may be answered from the Fake-IP pool or the cache, which
/// would say nothing about the DNS servers.
const DNS_NAME: &str = "cloudflare.com";

/// Most body bytes read by one download, whatever the server sends.
pub const MAX_DOWNLOAD_BYTES: u64 = 5_000_000;
/// Longest a probe runs. Hosts wait a little longer than this for the reply.
pub const MAX_PROBE_TIME: Duration = Duration::from_secs(46);
/// Most rows in a result, including the one that reports truncation.
pub const MAX_RESULTS: usize = 512;
/// Largest [`to_json`] of a result: the iOS host reads it into a buffer of this size.
const MAX_REPLY_BYTES: usize = 128 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// With [`ROUTE_TIMEOUT`], inside the limit of [`ProbeKind::Current`].
const LATENCY_TIMEOUT: Duration = Duration::from_millis(3_900);
const ROUTE_TIMEOUT: Duration = Duration::from_secs(2);
/// Under the resolver's own five seconds, so a server that never answers is always a `timeout`.
const DNS_TIMEOUT: Duration = Duration::from_millis(4_500);
const ALL_TIMEOUT: Duration = Duration::from_secs(45);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10);
const ALL_CONCURRENCY: usize = 4;
const MAX_ID_BYTES: usize = 64;
const MAX_NODE_CHARS: usize = 128;
const MAX_HEAD_BYTES: usize = 8 * 1024;
const MAX_CHAIN_DEPTH: usize = 8;

struct Target {
    host: &'static str,
    port: u16,
    path: &'static str,
    status: u16,
}

impl Target {
    fn metadata(&self) -> Metadata {
        Metadata {
            network: Network::Tcp,
            // Marks a health probe, so it does not count as use of a lazy group.
            conn_type: ConnType::Tunnel,
            internal: true,
            host: self.host.into(),
            dst_port: self.port,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeKind {
    /// Export what the engine's own health checks already measured. No traffic.
    Health,
    /// Connect through one node.
    Node,
    /// Connect through every node.
    All,
    /// Ask the configured DNS servers.
    Dns,
    /// Connect the way the rules route the fixed target now.
    Current,
    /// Download at most [`MAX_DOWNLOAD_BYTES`], the way the rules route its target now.
    Download,
}

impl ProbeKind {
    /// Under the device's own limit for the kind (`dingo_core::probe`).
    const fn limit(self) -> Duration {
        Duration::from_secs(match self {
            Self::Health | Self::Current => 6,
            Self::Node | Self::Dns => 8,
            Self::Download => 20,
            Self::All => MAX_PROBE_TIME.as_secs(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeRequest {
    pub id: String,
    pub revision: u64,
    pub kind: ProbeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl ProbeRequest {
    pub fn parse(json: &[u8]) -> Result<Self, &'static str> {
        serde_json::from_slice::<Self>(json)
            .ok()
            .filter(Self::is_valid)
            .ok_or("failed")
    }

    pub fn is_valid(&self) -> bool {
        let id = !self.id.is_empty()
            && self.id.len() <= MAX_ID_BYTES
            && self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        let node = match &self.node {
            Some(node) => {
                self.kind == ProbeKind::Node
                    && !node.is_empty()
                    && node.chars().count() <= MAX_NODE_CHARS
            }
            None => self.kind != ProbeKind::Node,
        };
        id && node && self.revision > 0
    }
}

/// Times are milliseconds; `checked_at` is Unix time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProbeRow {
    fn failed(reason: &str) -> Self {
        Self {
            checked_at: unix_ms(SystemTime::now()),
            reason: Some(reason.to_owned()),
            ..Self::default()
        }
    }

    fn of(name: &str, proxy: &Arc<dyn Proxy>) -> Self {
        Self {
            node: Some(name.to_owned()),
            protocol: Some(protocol(proxy.adapter_type())),
            checked_at: unix_ms(SystemTime::now()),
            ..Self::default()
        }
    }

    fn with(mut self, outcome: Result<Duration, &'static str>) -> Self {
        match outcome {
            Ok(latency) => {
                self.ok = true;
                self.latency_ms = Some(millis(latency));
            }
            Err(reason) => self.reason = Some(reason.to_owned()),
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub results: Vec<ProbeRow>,
}

/// The rows, or why the probe did not run: `busy`, `timeout`, `revision`, `inactive`,
/// `unknownNode` or `failed`. A target that could not be reached is a row, not an error.
pub type ProbeOutcome = Result<ProbeResult, &'static str>;

/// `{"id","results"}` or `{"error"}`.
pub fn to_json(outcome: &ProbeOutcome) -> String {
    match outcome {
        Ok(result) => serde_json::to_string(result).ok(),
        Err(error) => Some(format!(r#"{{"error":"{error}"}}"#)),
    }
    .unwrap_or_else(|| r#"{"error":"failed"}"#.to_owned())
}

fn cancellations() -> &'static watch::Sender<()> {
    static CANCEL: OnceLock<watch::Sender<()>> = OnceLock::new();
    CANCEL.get_or_init(|| watch::channel(()).0)
}

/// End the running probe, which reports `inactive`. Call when the engine stops.
pub fn cancel() {
    cancellations().send_replace(());
}

/// The one probe slot of the process.
struct Slot;

static BUSY: AtomicBool = AtomicBool::new(false);

impl Slot {
    fn take() -> Option<Self> {
        BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then_some(Self)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// A running engine to probe, detached from the lock that guards the engine.
pub struct ProbeHandle {
    runtime: tokio::runtime::Handle,
    tunnel: Tunnel,
    cancelled: watch::Receiver<()>,
}

impl ProbeHandle {
    /// `tunnel` is only called once cancellation is watched, so a stop between the two is seen.
    pub fn new(
        runtime: tokio::runtime::Handle,
        tunnel: impl FnOnce() -> Option<Tunnel>,
    ) -> Option<Self> {
        let cancelled = cancellations().subscribe();
        Some(Self {
            runtime,
            tunnel: tunnel()?,
            cancelled,
        })
    }

    /// Run `request` and wait for it, for a little over [`MAX_PROBE_TIME`] at most.
    /// `revision` is the configuration the engine runs. Must not be called on a runtime worker,
    /// nor while holding a lock that stopping the engine needs.
    pub fn run(self, request: ProbeRequest, revision: u64) -> ProbeOutcome {
        if !request.is_valid() {
            return Err("failed");
        }
        if request.revision != revision {
            return Err("revision");
        }
        let slot = match request.kind {
            ProbeKind::Health => None,
            _ => Some(Slot::take().ok_or("busy")?),
        };
        let Self {
            runtime,
            tunnel,
            mut cancelled,
        } = self;
        let id = request.id.clone();
        // The runtime drops the task, and with it `reply`, when the engine shuts down.
        let (reply, answer) = std::sync::mpsc::sync_channel(1);
        runtime.spawn(async move {
            let results = tokio::select! {
                biased;
                _ = cancelled.changed() => Err("inactive"),
                done = tokio::time::timeout(request.kind.limit(), Box::pin(execute(&tunnel, &request))) => {
                    done.unwrap_or(Err("timeout"))
                }
            };
            // Free before the caller sees the answer, so its next probe is not `busy`.
            drop(slot);
            let _ = reply.send(results);
        });
        match answer.recv_timeout(MAX_PROBE_TIME + Duration::from_secs(1)) {
            Ok(results) => results.map(|rows| ProbeResult {
                id,
                results: bounded(rows),
            }),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("timeout"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err("inactive"),
        }
    }
}

async fn execute(tunnel: &Tunnel, request: &ProbeRequest) -> Result<Vec<ProbeRow>, &'static str> {
    Ok(match request.kind {
        ProbeKind::Health => health(tunnel),
        ProbeKind::Dns => vec![dns(tunnel).await],
        ProbeKind::All => all(tunnel).await,
        ProbeKind::Node => {
            // Keeps the route table, whose dialer registry chained nodes resolve through.
            let route = tunnel.route_snapshot();
            let name = request.node.as_deref().unwrap_or_default();
            let proxy = nodes(&route).remove(name).ok_or("unknownNode")?;
            vec![ProbeRow::of(name, &proxy).with(latency(&proxy).await)]
        }
        ProbeKind::Current => vec![match current(tunnel, &LATENCY_TARGET).await {
            Ok(picked) => picked.row.with(latency(&picked.proxy).await),
            Err(row) => *row,
        }],
        ProbeKind::Download => vec![match current(tunnel, &DOWNLOAD_TARGET).await {
            Ok(picked) => download(picked.row, &picked.proxy).await,
            Err(row) => *row,
        }],
    })
}

/// What the rules picked. Holds its route table for the dial, as `ResolvedTarget` asks.
struct Picked {
    row: ProbeRow,
    proxy: Arc<dyn Proxy>,
    _route: Arc<RouteTable>,
}

fn same(a: &Arc<dyn Proxy>, b: *const ()) -> bool {
    Arc::as_ptr(a).cast::<()>() == b
}

/// The configured name. Every `type: direct` node calls itself `DIRECT`.
fn configured_name(route: &RouteTable, proxy: *const ()) -> Option<String> {
    route
        .proxies
        .iter()
        .find(|(_, known)| same(known, proxy))
        .map(|(name, _)| name.to_string())
}

fn name_of(route: &RouteTable, proxy: &Arc<dyn Proxy>) -> String {
    configured_name(route, Arc::as_ptr(proxy).cast()).unwrap_or_else(|| proxy.name().to_owned())
}

/// Every configured proxy and group by name, with the members only a group knows.
fn configured(route: &RouteTable) -> BTreeMap<String, Arc<dyn Proxy>> {
    let mut found = BTreeMap::new();
    let mut pending: Vec<(String, Arc<dyn Proxy>)> = route
        .proxies
        .iter()
        .map(|(name, proxy)| (name.to_string(), Arc::clone(proxy)))
        .collect();
    while let Some((name, proxy)) = pending.pop() {
        if found.contains_key(&name) {
            continue;
        }
        for member in proxy.member_proxies().unwrap_or_default() {
            pending.push((name_of(route, &member), member));
        }
        found.insert(name, proxy);
    }
    found.retain(|name, proxy| {
        !matches!(name.as_str(), "DIRECT" | "GLOBAL")
            && !matches!(
                proxy.adapter_type(),
                AdapterType::Reject
                    | AdapterType::RejectDrop
                    | AdapterType::Pass
                    | AdapterType::PassRule
                    | AdapterType::Compatible
                    | AdapterType::Rematch
                    | AdapterType::Dns
            )
    });
    found
}

fn nodes(route: &RouteTable) -> BTreeMap<String, Arc<dyn Proxy>> {
    let mut found = configured(route);
    found.retain(|_, proxy| proxy.member_proxies().is_none());
    found
}

fn health(tunnel: &Tunnel) -> Vec<ProbeRow> {
    let route = tunnel.route_snapshot();
    let found = configured(&route);
    let rows = found.iter().map(|(name, proxy)| {
        let mut row = ProbeRow::of(name, proxy);
        let mut measured = Some(Arc::clone(proxy));
        if let Some(members) = proxy.member_proxies() {
            row.group = row.node.take();
            row.node = proxy.current();
            let mut picked = members
                .into_iter()
                .filter(|member| row.node.as_deref() == Some(member.name()));
            measured = picked.next();
            // Several direct members share a name, and the group does not say which it uses.
            if let (Some(member), None) = (&measured, picked.next()) {
                row.node = Some(name_of(&route, member));
            }
        }
        let last = measured.and_then(|proxy| proxy.delay_history().pop());
        match last {
            None => row.reason = Some("not_measured".to_owned()),
            Some(last) if last.delay == 0 => {
                row.checked_at = unix_ms(last.time);
                row.reason = Some("check_failed".to_owned());
            }
            // Failed dials took it down after its last check, so that delay no longer holds.
            Some(_) if !proxy.alive() => row.reason = Some("marked_down".to_owned()),
            Some(last) => {
                row.ok = true;
                row.checked_at = unix_ms(last.time);
                row.latency_ms = Some(u64::from(last.delay));
            }
        }
        row
    });
    rows.collect()
}

/// Keep whole rows within [`MAX_RESULTS`] and [`MAX_REPLY_BYTES`], and end with one
/// `truncated` row when any are left out.
fn bounded(mut rows: Vec<ProbeRow>) -> Vec<ProbeRow> {
    // `all` has already marked the nodes it did not dial.
    let marked = rows
        .last()
        .is_some_and(|row| row.reason.as_deref() == Some("truncated"));
    if marked {
        rows.pop();
    }
    // A row and the comma after it.
    let size =
        |row: &ProbeRow| serde_json::to_vec(row).map_or(MAX_REPLY_BYTES, |json| json.len() + 1);
    // What the envelope with the longest id leaves, plus the comma the last row lacks.
    let room = MAX_REPLY_BYTES + 1 - r#"{"id":"","results":[]}"#.len() - MAX_ID_BYTES;
    if !marked && rows.len() <= MAX_RESULTS && rows.iter().map(size).sum::<usize>() <= room {
        return rows;
    }
    let marker = ProbeRow::failed("truncated");
    let mut used = size(&marker);
    let kept = rows
        .iter()
        .take(MAX_RESULTS - 1)
        .take_while(|row| {
            used += size(row);
            used <= room
        })
        .count();
    rows.truncate(kept);
    rows.push(marker);
    rows
}

async fn all(tunnel: &Tunnel) -> Vec<ProbeRow> {
    let route = tunnel.route_snapshot();
    let deadline = tokio::time::Instant::now() + ALL_TIMEOUT;
    let total = nodes(&route);
    let truncated = total.len() > MAX_RESULTS;
    let kept = if truncated {
        MAX_RESULTS - 1
    } else {
        total.len()
    };
    let probe = |(name, proxy): (String, Arc<dyn Proxy>)| {
        async move {
            if tokio::time::Instant::now() >= deadline {
                return ProbeRow::of(&name, &proxy).with(Err("not_run"));
            }
            let outcome = tokio::time::timeout_at(deadline, latency(&proxy)).await;
            ProbeRow::of(&name, &proxy).with(outcome.unwrap_or(Err("timeout")))
        }
        .boxed()
    };
    // Built before the stream: a closure held across an await here is not `Send` enough.
    let probes: Vec<_> = total.into_iter().take(kept).map(probe).collect();
    let mut rows: Vec<ProbeRow> = futures::stream::iter(probes)
        .buffered(ALL_CONCURRENCY)
        .collect()
        .await;
    if truncated {
        rows.push(ProbeRow::failed("truncated"));
    }
    rows
}

/// The node the rules pick for `target` now, and the group they name.
async fn current(tunnel: &Tunnel, target: &Target) -> Result<Picked, Box<ProbeRow>> {
    let mut metadata = target.metadata();
    let resolving = tunnel.inner().resolve_proxy_lazy(&mut metadata);
    let resolved = match tokio::time::timeout(ROUTE_TIMEOUT, resolving).await {
        Ok(Some(resolved)) => resolved,
        Ok(None) => return Err(Box::new(ProbeRow::failed("no_route"))),
        Err(_) => return Err(Box::new(ProbeRow::failed("timeout"))),
    };
    let blocked = |adapter: AdapterType| {
        matches!(
            adapter,
            AdapterType::Reject | AdapterType::RejectDrop | AdapterType::PassRule
        )
    };
    // The tunnel dials some built-ins itself; the table holds their equals.
    let route = &resolved.route;
    let adapter = Arc::as_ptr(&resolved.adapter).cast();
    let name =
        configured_name(route, adapter).unwrap_or_else(|| resolved.adapter.name().to_owned());
    let picked = match route.proxies.get(name.as_str()) {
        Some(proxy) => Arc::clone(proxy),
        None => {
            let reason = if blocked(resolved.adapter.adapter_type()) {
                "rejected"
            } else {
                "no_route"
            };
            return Err(Box::new(ProbeRow {
                node: Some(name),
                ..ProbeRow::failed(reason)
            }));
        }
    };
    let leaf = peek(Arc::clone(&picked), &metadata);
    let mut row = ProbeRow::of(&name_of(route, &leaf), &leaf);
    if picked.member_proxies().is_some() {
        row.group = Some(name);
    }
    if blocked(leaf.adapter_type()) {
        return Err(Box::new(row.with(Err("rejected"))));
    }
    Ok(Picked {
        row,
        proxy: leaf,
        _route: Arc::clone(route),
    })
}

/// The member each group on the way would dial, without counting it as a use.
fn peek(mut proxy: Arc<dyn Proxy>, metadata: &Metadata) -> Arc<dyn Proxy> {
    for _ in 0..MAX_CHAIN_DEPTH {
        match proxy.unwrap_proxy(metadata, false) {
            Some(next) => proxy = next,
            None => break,
        }
    }
    proxy
}

/// The leaves a dial through `proxy` passes, first hop first.
fn chain(
    proxy: &Arc<dyn Proxy>,
    metadata: &Metadata,
    depth: usize,
) -> Result<Vec<Arc<dyn Proxy>>, &'static str> {
    if depth >= MAX_CHAIN_DEPTH {
        return Err("chain_too_deep");
    }
    let leaf = peek(Arc::clone(proxy), metadata);
    if let Some(members) = leaf.member_proxies() {
        if leaf.adapter_type() != AdapterType::Relay || members.is_empty() {
            return Err("no_available_node");
        }
        let mut hops = chain(&members[0], metadata, depth + 1)?;
        for member in &members[1..] {
            let hop = peek(Arc::clone(member), metadata);
            if hop.member_proxies().is_some() {
                hops.extend(chain(&hop, metadata, depth + 1)?);
            } else {
                hops.push(hop);
            }
        }
        return Ok(hops);
    }
    if !leaf.has_configured_dialer() {
        return Ok(vec![leaf]);
    }
    let front = leaf.dialer_hop(metadata).ok_or("no_available_node")?;
    let mut hops = chain(&front, metadata, depth + 1)?;
    hops.push(leaf);
    Ok(hops)
}

/// Dial `target` through `proxy`, finish TLS and read the response head. Returns the stream and
/// how many body bytes arrived with the head.
async fn request(
    proxy: &Arc<dyn Proxy>,
    target: &Target,
) -> Result<(Box<dyn Stream>, usize), &'static str> {
    let metadata = target.metadata();
    let mut hops = chain(proxy, &metadata, 0)?;
    let dialled = if hops.len() == 1 {
        hops.remove(0).dial_tcp(&metadata).await
    } else {
        RelayGroup::new("probe", hops).dial_tcp(&metadata).await
    };
    let conn = dialled.map_err(|error| dial_reason(&error))?;
    let tls = TlsLayer::new(&TlsConfig::new(target.host)).map_err(|_| "tls_failed")?;
    let mut stream = tls
        .connect(Box::new(conn))
        .await
        .map_err(|_| "tls_failed")?;
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Dingo\r\nAccept: */*\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|_| "connection_closed")?;
    stream.flush().await.map_err(|_| "connection_closed")?;

    let mut buffer = Vec::with_capacity(1024);
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break at + 4;
        }
        if buffer.len() >= MAX_HEAD_BYTES {
            return Err("invalid_response");
        }
        match stream.read_buf(&mut buffer).await {
            Ok(0) | Err(_) => return Err("connection_closed"),
            Ok(_) => {}
        }
    };
    if status(&buffer) != Some(target.status) {
        return Err("unexpected_status");
    }
    Ok((stream, buffer.len() - end))
}

fn status(head: &[u8]) -> Option<u16> {
    let line = head.split(|byte| *byte == b'\r').next()?;
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
}

async fn latency(proxy: &Arc<dyn Proxy>) -> Result<Duration, &'static str> {
    let started = Instant::now();
    within(LATENCY_TIMEOUT, request(proxy, &LATENCY_TARGET)).await?;
    Ok(started.elapsed())
}

async fn within<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, &'static str>>,
) -> Result<T, &'static str> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or(Err("timeout"))
}

/// `latency_ms` is the time to the response head, `bytes` and `duration_ms` the body after it.
async fn download(mut row: ProbeRow, proxy: &Arc<dyn Proxy>) -> ProbeRow {
    let started = Instant::now();
    let (mut stream, early) = match within(CONNECT_TIMEOUT, request(proxy, &DOWNLOAD_TARGET)).await
    {
        Ok(answer) => answer,
        Err(reason) => return row.with(Err(reason)),
    };
    row.latency_ms = Some(millis(started.elapsed()));
    let limit = MAX_DOWNLOAD_BYTES.saturating_sub(early as u64);
    let (bytes, elapsed, reason) = read_body(&mut stream, limit, DOWNLOAD_TIMEOUT).await;
    if bytes > 0 {
        row.bytes = Some(bytes);
        row.duration_ms = Some(millis(elapsed));
    }
    // A slow node that hits the time limit was still measured.
    row.ok = bytes > 0 && matches!(reason, None | Some("time_limit"));
    row.reason = reason.map(str::to_owned);
    row
}

/// Read and discard up to `limit` bytes for up to `time`.
pub(crate) async fn read_body(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: u64,
    time: Duration,
) -> (u64, Duration, Option<&'static str>) {
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + time;
    let mut buffer = vec![0u8; 32 * 1024];
    let mut bytes = 0u64;
    while bytes < limit {
        let want =
            usize::try_from(limit - bytes).map_or(buffer.len(), |left| left.min(buffer.len()));
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer[..want])).await {
            Err(_) => return (bytes, started.elapsed(), Some("time_limit")),
            Ok(Ok(0) | Err(_)) => return (bytes, started.elapsed(), Some("connection_closed")),
            Ok(Ok(read)) => bytes += read as u64,
        }
    }
    (bytes, started.elapsed(), None)
}

async fn dns(tunnel: &Tunnel) -> ProbeRow {
    let resolver = tunnel.resolver();
    let query = dns_query();
    let started = Instant::now();
    // Boxed: the Apple engine's workers have 1 MiB stacks, and this future is large.
    let asked = Box::pin(meow_dns::DnsServer::handle_query(&query, &resolver));
    let answer = within(DNS_TIMEOUT, async { asked.await.map_err(|_| "dns_failed") }).await;
    let elapsed = started.elapsed();
    let row = ProbeRow {
        checked_at: unix_ms(SystemTime::now()),
        ..ProbeRow::default()
    };
    row.with(answer.and_then(|answer| {
        // Response code, then the number of answers.
        let answered = answer.len() >= 12
            && answer[3] & 0x0f == 0
            && u16::from_be_bytes([answer[6], answer[7]]) > 0;
        if answered {
            Ok(elapsed)
        } else {
            Err("dns_failed")
        }
    }))
}

fn dns_query() -> Vec<u8> {
    // Id, recursion desired, one question.
    let mut query = vec![0x44, 0x47, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in DNS_NAME.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    // Root, type NS, class IN.
    query.extend_from_slice(&[0, 0, 2, 0, 1]);
    query
}

/// A fixed word: error text can name servers.
fn dial_reason(error: &MeowError) -> &'static str {
    if error.is_capability_error() {
        return "unsupported";
    }
    if error.is_local_resource_error() {
        return "local_resources";
    }
    match meow_common::failure_reason(&error.to_string()) {
        "timed out" => "timeout",
        "connection refused" => "connection_refused",
        "connection reset" => "connection_reset",
        "TLS handshake failed" => "tls_failed",
        "name resolution failed" => "resolve_failed",
        "network unreachable" => "network_unreachable",
        meow_common::CLOSED_BEFORE_REPLY => "connection_closed",
        _ => "connection_failed",
    }
}

fn protocol(adapter: AdapterType) -> String {
    format!("{adapter:?}").to_ascii_lowercase()
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// Rounds a completed measurement up to 1 ms, so 0 never appears.
fn millis(time: Duration) -> u64 {
    (time.as_millis() as u64).max(1)
}
