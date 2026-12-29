//! Truthful, bounded local flow statistics and strictly opt-in completed
//! connection diagnostics for the Windows Dingo engine.
//!
//! Mirrors `engine/diagnostics.rs` privacy and truthfulness invariants:
//! - Opt-in server diagnostics (`connections`) default OFF, establish an
//!   enable-time boundary and snapshot pre-existing active/closed TCP & UDP IDs
//!   so earlier connections are never backfilled, clear immediately on opt-out,
//!   and emit only ended connections with valid bare ASCII hostnames (<= 32
//!   records, <= 60 KiB, status never `"active"`).
//! - Local UI flow statistics (`flows`, `activeTcp`, `partial`) operate
//!   independently of diagnostics opt-in, drain both TCP (`Statistics`) and
//!   TUN UDP (`UdpFlowTracker`) incrementally via a Weak-gated adaptive
//!   background sampler and on every `status()` poll (<= 128 rows, <= 192 KiB).
//! - Status and `latencyMs` are derived truthfully from `ConnNotes` (TCP) and
//!   actual `dial_udp`/relay outcomes (UDP); raw notes, error strings, IPs,
//!   CIDRs, URLs, credentials, process names, and YAML are never emitted.
//! - `detail` (`meow_config::flow_detail`) adds only enums, the destination port,
//!   a fixed protocol identifier and sanitized group/node names, each omitted
//!   when it was not observed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meow_common::conn_notes::ConnNotes;
use meow_common::{AdapterType, MeowError, Metadata, Network, ProxyAdapter};
use meow_config::flow_detail::{
    self, AppProtocol, FlowDetail, MAX_ROUTE_HOPS, TcpFlow, UdpDetail, is_timeout_text,
};
use meow_tunnel::Tunnel;
use meow_tunnel::statistics::{ConnectionDetail, ConnectionInfo, RECENTLY_CLOSED_CAPACITY};
use parking_lot::Mutex;
use serde::Serialize;
use uuid::Uuid;

// Opt-in diagnostics caps (matching `engine/diagnostics.rs`).
const DIAG_MAX_BATCH_SIZE: usize = 32;
const DIAG_MAX_PAYLOAD_BYTES: usize = 60 * 1024;
const DIAG_SEEN_IDS_CAPACITY: usize = 1024;
const MAX_LABEL_CHARS: usize = 128;

// Local flow collector caps (matching `engine/diagnostics.rs`).
const FLOW_MAX_ROWS_PER_CALL: usize = 128;
const FLOW_RESERVED_CLOSED_SLOTS: usize = 64;
const FLOW_MAX_PAYLOAD_BYTES: usize = 192 * 1024;
const FLOW_CLOSED_BUFFER_CAPACITY: usize = 2048;
const FLOW_SEEN_CLOSED_CAPACITY: usize = 4096;
const FLOW_SAMPLER_IDLE_MS: u64 = 1000;
const FLOW_SAMPLER_ACTIVE_MS: u64 = 100;
const FLOW_SAMPLER_BURST_MS: u64 = 25;
const FLOW_SAMPLER_BURST_THRESHOLD: usize = 32;
const FLOW_SAMPLER_IDLE_TICKS: u8 = 10;

// Bounded UDP flow tracker limits.
const UDP_ACTIVE_CAPACITY: usize = 2048;
const UDP_RECENTLY_CLOSED_CAPACITY: usize = 256;

const UDP_OUTCOME_CLOSED: u8 = 0;
const UDP_OUTCOME_FAILED: u8 = 1;
const UDP_OUTCOME_TIMEOUT: u8 = 2;
const UDP_OUTCOME_BLOCKED: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowNetwork {
    Tcp,
    Udp,
}

impl From<Network> for FlowNetwork {
    fn from(net: Network) -> Self {
        match net {
            Network::Tcp => Self::Tcp,
            Network::Udp => Self::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowStatus {
    Active,
    Closed,
    Blocked,
    Failed,
    Timeout,
}

impl FlowStatus {
    fn to_udp_outcome_code(self) -> u8 {
        match self {
            Self::Closed | Self::Active => UDP_OUTCOME_CLOSED,
            Self::Failed => UDP_OUTCOME_FAILED,
            Self::Timeout => UDP_OUTCOME_TIMEOUT,
            Self::Blocked => UDP_OUTCOME_BLOCKED,
        }
    }

    fn from_udp_outcome_code(code: u8) -> Self {
        match code {
            UDP_OUTCOME_FAILED => Self::Failed,
            UDP_OUTCOME_TIMEOUT => Self::Timeout,
            UDP_OUTCOME_BLOCKED => Self::Blocked,
            _ => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticConnection {
    pub id: String,
    pub started_at: i64,
    pub ended_at: i64,
    pub domain: String,
    pub uploaded: u64,
    pub downloaded: u64,
    pub route: Vec<String>,
    pub rule: String,
    pub policy: String,
    pub outbound: String,
    pub network: FlowNetwork,
    pub status: FlowStatus,
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<FlowDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRow {
    pub id: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub domain: String,
    /// The whole chain, leaf first like [`DiagnosticConnection::route`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<String>,
    pub rule: String,
    pub policy: String,
    pub outbound: String,
    pub uploaded: u64,
    pub downloaded: u64,
    pub count: u64,
    pub network: FlowNetwork,
    pub status: FlowStatus,
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<FlowDetail>,
}

/// Top-level JSON object returned by `Engine::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStatusPayload {
    pub uploaded: u64,
    pub downloaded: u64,
    pub connections: Vec<DiagnosticConnection>,
    pub flows: Vec<FlowRow>,
    pub active_tcp: u64,
    pub partial: bool,
}

/// Per-engine telemetry coordinator (no process-global leakage across sessions).
#[derive(Default)]
pub struct TelemetryHub {
    udp: Mutex<UdpFlowTracker>,
    flows: Mutex<FlowCollector>,
    diagnostics: Mutex<DiagnosticsCollector>,
}

/// A pair of cumulative counters and its process-local monotonic sample time.
pub struct Traffic {
    pub uploaded: u64,
    pub downloaded: u64,
    pub sampled_at: u64,
}

impl Traffic {
    pub fn new(uploaded: u64, downloaded: u64) -> Self {
        static START: OnceLock<Instant> = OnceLock::new();
        Self {
            uploaded,
            downloaded,
            sampled_at: START.get_or_init(Instant::now).elapsed().as_millis() as u64,
        }
    }

    pub fn read(tunnel: &Tunnel) -> Self {
        let (up, down) = tunnel.statistics().snapshot();
        Self::new(up.max(0) as u64, down.max(0) as u64)
    }
}

impl TelemetryHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Initialize trackers for `tunnel` and spawn the Weak-gated adaptive
    /// background sampler inside the active Tokio runtime.
    pub fn attach_and_spawn_sampler(self: &Arc<Self>, tunnel: &Tunnel, diagnostics_enabled: bool) {
        let stats = tunnel.statistics();
        let tunnel_id = Arc::as_ptr(stats) as usize;
        self.udp.lock().reset_for_tunnel(tunnel_id);
        self.flows.lock().reset_for_tunnel(tunnel_id);
        self.diagnostics
            .lock()
            .set_enabled(diagnostics_enabled, Some(tunnel), &self.udp, now_unix_ms());

        let weak_stats: Weak<meow_tunnel::statistics::Statistics> = Arc::downgrade(stats);
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let mut sleep_ms = FLOW_SAMPLER_ACTIVE_MS;
            let mut last_traffic = (0, 0);
            let mut idle_ticks: u8 = 0;

            loop {
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                let Some(stats) = weak_stats.upgrade() else {
                    break;
                };
                let active_tcp = stats.active_connection_count();
                let traffic = stats.snapshot();
                let closed_tcp = stats.recently_closed();
                let (active_udp, closed_udp) = {
                    let guard = hub.udp.lock();
                    (
                        guard.active_count_for_tunnel(tunnel_id),
                        guard.recently_closed_for_tunnel(tunnel_id),
                    )
                };
                let new_closed = {
                    let mut guard = hub.flows.lock();
                    let n_tcp = guard.ingest_closed_details(tunnel_id, &closed_tcp);
                    let n_udp = guard.ingest_closed_udp(tunnel_id, &closed_udp);
                    n_tcp.saturating_add(n_udp)
                };

                if new_closed >= FLOW_SAMPLER_BURST_THRESHOLD {
                    idle_ticks = 0;
                    sleep_ms = FLOW_SAMPLER_BURST_MS;
                } else if new_closed > 0
                    || active_tcp > 0
                    || active_udp > 0
                    || traffic != last_traffic
                {
                    idle_ticks = 0;
                    sleep_ms = FLOW_SAMPLER_ACTIVE_MS;
                } else {
                    idle_ticks = idle_ticks.saturating_add(1);
                    sleep_ms = if idle_ticks >= FLOW_SAMPLER_IDLE_TICKS {
                        FLOW_SAMPLER_IDLE_MS
                    } else {
                        FLOW_SAMPLER_ACTIVE_MS
                    };
                }
                last_traffic = traffic;
            }
        });
    }

    pub fn set_diagnostics_enabled(&self, enabled: bool, tunnel: &Tunnel) {
        self.diagnostics
            .lock()
            .set_enabled(enabled, Some(tunnel), &self.udp, now_unix_ms());
    }

    /// Snapshot cumulative traffic, opt-in diagnostics (`connections`), and
    /// bounded local flow statistics (`flows`, `activeTcp`, `partial`).
    pub fn snapshot_status(&self, tunnel: &Tunnel, diagnostics: bool) -> EngineStatusPayload {
        self.set_diagnostics_enabled(diagnostics, tunnel);

        let Traffic {
            uploaded,
            downloaded,
            ..
        } = Traffic::read(tunnel);

        let connections = self
            .diagnostics
            .lock()
            .collect_recent(Some(tunnel), &self.udp);
        let (active_tcp, flows, partial) = self.flows.lock().collect_snapshot(tunnel, &self.udp);

        EngineStatusPayload {
            uploaded,
            downloaded,
            connections,
            flows,
            active_tcp,
            partial,
        }
    }

    /// Clear all active/buffered flow and diagnostics state on stop.
    pub fn reset(&self) {
        self.udp.lock().reset();
        self.flows.lock().reset();
        self.diagnostics.lock().reset();
    }

    /// Begin tracking a live TUN UDP flow. Dropping the returned [`UdpFlowGuard`]
    /// transitions the flow into `recently_closed` with its final counters and outcome.
    pub fn start_udp_flow(
        self: &Arc<Self>,
        tunnel: &Tunnel,
        metadata: &Metadata,
        rule_name: &str,
        rule_payload: &str,
        proxy: &dyn ProxyAdapter,
        detail: FlowDetail,
    ) -> UdpFlowGuard {
        let tunnel_id = Arc::as_ptr(tunnel.statistics()) as usize;
        let started_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(1);
        let id = Uuid::new_v4();
        let (chain, _) = connection_chain_and_leaf_type(proxy, metadata);
        let route = flow_detail::route(chain.iter().map(String::as_str));
        let rule = format_rule_label(rule_name, rule_payload);
        let (policy, outbound) = format_policy_and_outbound_strs(&chain, &rule);
        let domain = sanitize_domain(&metadata.host)
            .or_else(|| sanitize_domain(&metadata.sniff_host))
            .unwrap_or_default();

        let flow = Arc::new(UdpActiveFlow {
            tunnel_id,
            id_u128: id.as_u128(),
            id_str: id.to_string(),
            started_at,
            domain,
            route,
            rule,
            policy,
            outbound,
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            outcome: AtomicU8::new(UDP_OUTCOME_CLOSED),
            detail: UdpDetail::new(detail),
        });
        let tracked = self.udp.lock().begin_active(Arc::clone(&flow));
        UdpFlowGuard {
            hub: Arc::clone(self),
            flow,
            tracked,
        }
    }

    /// Record an immediately ended TUN UDP flow (e.g. REJECT rule or failed `dial_udp`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_immediate_udp_outcome(
        &self,
        tunnel: &Tunnel,
        metadata: &Metadata,
        rule_name: &str,
        rule_payload: &str,
        proxy: &dyn ProxyAdapter,
        started_at: u64,
        status: FlowStatus,
        detail: FlowDetail,
    ) {
        let tunnel_id = Arc::as_ptr(tunnel.statistics()) as usize;
        let ended_at = u64::try_from(now_unix_ms().max(1))
            .unwrap_or(1)
            .max(started_at)
            .max(1);
        let id = Uuid::new_v4();
        let (chain, _) = connection_chain_and_leaf_type(proxy, metadata);
        let route = flow_detail::route(chain.iter().map(String::as_str));
        let rule = format_rule_label(rule_name, rule_payload);
        let (policy, outbound) = format_policy_and_outbound_strs(&chain, &rule);
        let domain = sanitize_domain(&metadata.host)
            .or_else(|| sanitize_domain(&metadata.sniff_host))
            .unwrap_or_default();

        self.udp.lock().record_immediate_ended(
            tunnel_id,
            UdpClosedFlow {
                id_u128: id.as_u128(),
                id_str: id.to_string(),
                started_at: started_at.max(1),
                ended_at,
                domain,
                route,
                rule,
                policy,
                outbound,
                uploaded: 0,
                downloaded: 0,
                status,
                latency_ms: None,
                detail: detail.into_option(),
            },
        );
    }
}

/// The route part of a UDP flow's detail; `notes` are its dial's, once it dialed.
pub fn udp_detail(
    proxy: &dyn ProxyAdapter,
    metadata: &Metadata,
    app_protocol: Option<AppProtocol>,
    notes: Option<&ConnNotes>,
) -> FlowDetail {
    flow_detail::udp_detail(proxy, metadata, app_protocol, notes)
}

/// Helper to check whether a proxy adapter represents a REJECT/blocked action.
pub fn is_blocked_proxy(proxy: &dyn ProxyAdapter, metadata: &Metadata) -> bool {
    let (_, leaf_type) = connection_chain_and_leaf_type(proxy, metadata);
    is_blocked_adapter_type(leaf_type)
}

/// Classify a `meow_common::MeowError` from `dial_udp` or packet I/O into
/// `FlowStatus::Timeout` or `FlowStatus::Failed`.
pub fn classify_meow_error(err: &MeowError) -> FlowStatus {
    if let MeowError::Io(io_err) = err
        && io_err.kind() == io::ErrorKind::TimedOut
    {
        return FlowStatus::Timeout;
    }
    if is_timeout_text(&err.to_string()) {
        FlowStatus::Timeout
    } else {
        FlowStatus::Failed
    }
}

pub fn now_unix_ms_u64() -> u64 {
    u64::try_from(now_unix_ms().max(1)).unwrap_or(1)
}

// ---------------------------------------------------------------------------
// Bounded UDP Flow Tracker
// ---------------------------------------------------------------------------

struct UdpActiveFlow {
    tunnel_id: usize,
    id_u128: u128,
    id_str: String,
    started_at: u64,
    domain: String,
    route: Vec<String>,
    rule: String,
    policy: String,
    outbound: String,
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    outcome: AtomicU8,
    detail: UdpDetail,
}

impl UdpActiveFlow {
    fn to_active_flow_row(&self) -> FlowRow {
        FlowRow {
            id: self.id_str.clone(),
            started_at: self.started_at,
            ended_at: 0,
            domain: self.domain.clone(),
            route: self.route.clone(),
            rule: self.rule.clone(),
            policy: self.policy.clone(),
            outbound: self.outbound.clone(),
            uploaded: self.uploaded.load(Ordering::Relaxed),
            downloaded: self.downloaded.load(Ordering::Relaxed),
            count: 1,
            network: FlowNetwork::Udp,
            status: FlowStatus::Active,
            latency_ms: None,
            detail: self.detail.active(),
        }
    }
}

/// Cloneable counter handle so a spawned reply-reader task can bump download
/// bytes and terminal error outcome without extending the guard lifetime.
#[derive(Clone)]
pub struct UdpFlowHandle {
    flow: Arc<UdpActiveFlow>,
}

impl UdpFlowHandle {
    pub fn add_download(&self, bytes: u64) {
        self.flow.downloaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn set_outcome(&self, status: FlowStatus) {
        let code = status.to_udp_outcome_code();
        if code != UDP_OUTCOME_CLOSED {
            let _ = self.flow.outcome.compare_exchange(
                UDP_OUTCOME_CLOSED,
                code,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    /// Record why the relay broke, for the row's status and its detail.
    pub fn fail(&self, err: &MeowError, writing: bool) {
        self.flow
            .detail
            .fail(flow_detail::classify_relay_error(err, writing));
        self.set_outcome(classify_meow_error(err));
    }

    /// The engine is ending the flow itself.
    pub fn interrupt(&self) {
        self.flow.detail.interrupt();
    }
}

/// RAII guard for a live TUN UDP flow.
pub struct UdpFlowGuard {
    hub: Arc<TelemetryHub>,
    flow: Arc<UdpActiveFlow>,
    tracked: bool,
}

impl UdpFlowGuard {
    pub fn handle(&self) -> UdpFlowHandle {
        UdpFlowHandle {
            flow: Arc::clone(&self.flow),
        }
    }

    pub fn add_upload(&self, bytes: u64) {
        self.flow.uploaded.fetch_add(bytes, Ordering::Relaxed);
    }
}

impl Drop for UdpFlowGuard {
    fn drop(&mut self) {
        if self.tracked {
            let ended_at = now_unix_ms_u64();
            self.hub
                .udp
                .lock()
                .finish_active(self.flow.tunnel_id, self.flow.id_u128, ended_at);
        }
    }
}

#[derive(Debug, Clone)]
struct UdpClosedFlow {
    id_u128: u128,
    id_str: String,
    started_at: u64,
    ended_at: u64,
    domain: String,
    route: Vec<String>,
    rule: String,
    policy: String,
    outbound: String,
    uploaded: u64,
    downloaded: u64,
    status: FlowStatus,
    latency_ms: Option<u64>,
    detail: Option<FlowDetail>,
}

impl UdpClosedFlow {
    fn to_flow_row(&self) -> FlowRow {
        FlowRow {
            id: self.id_str.clone(),
            started_at: self.started_at,
            ended_at: self.ended_at.max(self.started_at).max(1),
            domain: self.domain.clone(),
            route: self.route.clone(),
            rule: self.rule.clone(),
            policy: self.policy.clone(),
            outbound: self.outbound.clone(),
            uploaded: self.uploaded,
            downloaded: self.downloaded,
            count: 1,
            network: FlowNetwork::Udp,
            status: self.status,
            latency_ms: self.latency_ms,
            detail: self.detail.clone(),
        }
    }
}

#[derive(Default)]
struct UdpFlowTracker {
    tunnel_id: Option<usize>,
    active: HashMap<u128, Arc<UdpActiveFlow>>,
    recently_closed: VecDeque<UdpClosedFlow>,
    active_overflowed: bool,
}

impl UdpFlowTracker {
    fn reset(&mut self) {
        self.tunnel_id = None;
        self.active.clear();
        self.recently_closed.clear();
        self.active_overflowed = false;
    }

    fn reset_for_tunnel(&mut self, tunnel_id: usize) {
        self.reset();
        self.tunnel_id = Some(tunnel_id);
    }

    fn push_closed(&mut self, closed: UdpClosedFlow) {
        self.recently_closed.push_front(closed);
        while self.recently_closed.len() > UDP_RECENTLY_CLOSED_CAPACITY {
            self.recently_closed.pop_back();
        }
    }

    fn begin_active(&mut self, flow: Arc<UdpActiveFlow>) -> bool {
        if self.tunnel_id != Some(flow.tunnel_id) {
            return false;
        }
        if self.active.len() >= UDP_ACTIVE_CAPACITY {
            self.active_overflowed = true;
            return false;
        }
        self.active.insert(flow.id_u128, flow);
        true
    }

    fn finish_active(&mut self, tunnel_id: usize, id_u128: u128, ended_at: u64) {
        if self.tunnel_id != Some(tunnel_id) {
            return;
        }
        let Some(flow) = self.active.remove(&id_u128) else {
            return;
        };
        let status = FlowStatus::from_udp_outcome_code(flow.outcome.load(Ordering::Acquire));
        let final_ended_at = ended_at.max(flow.started_at).max(1);
        let uploaded = flow.uploaded.load(Ordering::Relaxed);
        let downloaded = flow.downloaded.load(Ordering::Relaxed);
        self.push_closed(UdpClosedFlow {
            id_u128: flow.id_u128,
            id_str: flow.id_str.clone(),
            started_at: flow.started_at,
            ended_at: final_ended_at,
            domain: flow.domain.clone(),
            route: flow.route.clone(),
            rule: flow.rule.clone(),
            policy: flow.policy.clone(),
            outbound: flow.outbound.clone(),
            uploaded,
            downloaded,
            status,
            latency_ms: None,
            detail: flow.detail.ended(uploaded, downloaded),
        });
    }

    fn record_immediate_ended(&mut self, tunnel_id: usize, closed: UdpClosedFlow) {
        if self.tunnel_id != Some(tunnel_id) {
            return;
        }
        self.push_closed(closed);
    }

    fn active_count_for_tunnel(&self, tunnel_id: usize) -> usize {
        if self.tunnel_id == Some(tunnel_id) {
            self.active.len()
        } else {
            0
        }
    }

    fn active_ids_for_tunnel(&self, tunnel_id: usize) -> Vec<String> {
        if self.tunnel_id != Some(tunnel_id) {
            return Vec::new();
        }
        self.active.values().map(|f| f.id_str.clone()).collect()
    }

    fn recently_closed_for_tunnel(&self, tunnel_id: usize) -> Vec<UdpClosedFlow> {
        if self.tunnel_id != Some(tunnel_id) {
            return Vec::new();
        }
        self.recently_closed.iter().cloned().collect()
    }

    fn snapshot_for_tunnel(&mut self, tunnel_id: usize) -> (Vec<FlowRow>, Vec<UdpClosedFlow>, bool) {
        if self.tunnel_id != Some(tunnel_id) {
            return (Vec::new(), Vec::new(), false);
        }
        let active_rows = self.active.values().map(|f| f.to_active_flow_row()).collect();
        let closed_rows = self.recently_closed.iter().cloned().collect();
        let overflowed = self.active_overflowed;
        self.active_overflowed = false;
        (active_rows, closed_rows, overflowed)
    }
}

// ---------------------------------------------------------------------------
// Bounded Deduplication Rings
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SeenIds {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenIds {
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if !self.set.insert(id.clone()) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > DIAG_SEEN_IDS_CAPACITY {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

#[derive(Default)]
struct SeenFlowIds {
    set: HashSet<u128>,
    order: VecDeque<u128>,
}

impl SeenFlowIds {
    fn contains(&self, id: &u128) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: u128, cap: usize) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

// ---------------------------------------------------------------------------
// Opt-in Server Diagnostics Collector
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DiagnosticsCollector {
    enabled: bool,
    enabled_since_ms: Option<i64>,
    tunnel_id: Option<usize>,
    seen_ids: SeenIds,
}

impl DiagnosticsCollector {
    fn reset(&mut self) {
        self.enabled = false;
        self.enabled_since_ms = None;
        self.tunnel_id = None;
        self.seen_ids.clear();
    }

    fn set_enabled(
        &mut self,
        enable: bool,
        tunnel: Option<&Tunnel>,
        udp: &Mutex<UdpFlowTracker>,
        now_ms: i64,
    ) {
        if !enable {
            self.reset();
            return;
        }

        let current_tid = tunnel.map(|t| Arc::as_ptr(t.statistics()) as usize);
        let was_enabled = self.enabled;
        let tunnel_changed = current_tid.is_some() && current_tid != self.tunnel_id;
        let boundary = floor_to_second(now_ms);

        if !was_enabled || (tunnel_changed && self.tunnel_id.is_some()) {
            self.enabled = true;
            self.enabled_since_ms = Some(boundary);
            self.seen_ids.clear();
        }

        if let Some(t) = tunnel {
            t.set_connection_notes(true);
            if !was_enabled || tunnel_changed {
                let tid = Arc::as_ptr(t.statistics()) as usize;
                for detail in t.statistics().recently_closed() {
                    self.seen_ids.insert(detail.info.id.to_string());
                }
                for active in t.statistics().active_connections() {
                    self.seen_ids.insert(active.id.to_string());
                }
                let (udp_active_ids, udp_closed) = {
                    let guard = udp.lock();
                    (
                        guard.active_ids_for_tunnel(tid),
                        guard.recently_closed_for_tunnel(tid),
                    )
                };
                for id in udp_active_ids {
                    self.seen_ids.insert(id);
                }
                for closed in udp_closed {
                    self.seen_ids.insert(closed.id_str);
                }
            }
            self.tunnel_id = current_tid;
        }
    }

    fn collect_recent(
        &mut self,
        tunnel: Option<&Tunnel>,
        udp: &Mutex<UdpFlowTracker>,
    ) -> Vec<DiagnosticConnection> {
        if !self.enabled {
            return Vec::new();
        }
        let Some(t) = tunnel else {
            return Vec::new();
        };
        let tid = Arc::as_ptr(t.statistics()) as usize;
        let closed_tcp = t.statistics().recently_closed();
        let closed_udp = udp.lock().recently_closed_for_tunnel(tid);
        self.collect_from_sources(&closed_tcp, &closed_udp)
    }

    fn collect_from_sources(
        &mut self,
        details_newest_first: &[ConnectionDetail],
        udp_closed_newest_first: &[UdpClosedFlow],
    ) -> Vec<DiagnosticConnection> {
        if !self.enabled {
            return Vec::new();
        }

        let mut candidates =
            Vec::with_capacity(details_newest_first.len() + udp_closed_newest_first.len());

        for detail in details_newest_first.iter().rev() {
            if !detail.closed || detail.info.metadata.is_internal() {
                continue;
            }
            let id = detail.info.id.to_string();
            if self.seen_ids.contains(&id) {
                continue;
            }
            let Some(started_at) = parse_rfc3339_to_unix_ms(&detail.info.start) else {
                self.seen_ids.insert(id);
                continue;
            };
            let Some(raw_ended_at) = detail.end.as_deref().and_then(parse_rfc3339_to_unix_ms)
            else {
                self.seen_ids.insert(id);
                continue;
            };
            let ended_at = raw_ended_at.max(started_at);

            if let Some(boundary) = self.enabled_since_ms
                && (started_at < boundary || ended_at < boundary)
            {
                self.seen_ids.insert(id);
                continue;
            }

            let Some(domain) = sanitize_domain(&detail.info.metadata.host)
                .or_else(|| sanitize_domain(&detail.info.metadata.sniff_host))
            else {
                self.seen_ids.insert(id);
                continue;
            };

            let uploaded = u64::try_from(detail.info.counters.upload_bytes().max(0)).unwrap_or(0);
            let downloaded =
                u64::try_from(detail.info.counters.download_bytes().max(0)).unwrap_or(0);
            let route = flow_detail::route(detail.info.chains.iter().map(AsRef::as_ref));
            let rule = format_rule_label(&detail.info.rule, &detail.info.rule_payload);
            let (policy, outbound) = format_policy_and_outbound(&detail.info.chains, &rule);
            let network = FlowNetwork::from(detail.info.metadata.network);
            let notes = detail.notes.get().or_else(|| detail.info.counters.notes());
            let (status, latency_ms) =
                classify_connection_outcome(network, &detail.info.chains, notes, true);
            debug_assert_ne!(status, FlowStatus::Active);
            let detail = flow_detail::tcp_detail(
                &TcpFlow {
                    metadata: &detail.info.metadata,
                    chains: &detail.info.chains,
                    notes,
                    closed: true,
                    blocked: status == FlowStatus::Blocked,
                    uploaded,
                    downloaded,
                },
            );

            candidates.push(DiagnosticConnection {
                id,
                started_at,
                ended_at,
                domain,
                uploaded,
                downloaded,
                route,
                rule,
                policy,
                outbound,
                network,
                status,
                latency_ms,
                detail,
            });
        }

        for closed in udp_closed_newest_first.iter().rev() {
            if closed.status == FlowStatus::Active || self.seen_ids.contains(&closed.id_str) {
                continue;
            }
            let Ok(started_at) = i64::try_from(closed.started_at) else {
                self.seen_ids.insert(closed.id_str.clone());
                continue;
            };
            let Ok(raw_ended_at) = i64::try_from(closed.ended_at) else {
                self.seen_ids.insert(closed.id_str.clone());
                continue;
            };
            let ended_at = raw_ended_at.max(started_at);

            if let Some(boundary) = self.enabled_since_ms
                && (started_at < boundary || ended_at < boundary)
            {
                self.seen_ids.insert(closed.id_str.clone());
                continue;
            }

            let Some(domain) = sanitize_domain(&closed.domain) else {
                self.seen_ids.insert(closed.id_str.clone());
                continue;
            };

            candidates.push(DiagnosticConnection {
                id: closed.id_str.clone(),
                started_at,
                ended_at,
                domain,
                uploaded: closed.uploaded,
                downloaded: closed.downloaded,
                route: closed.route.clone(),
                rule: closed.rule.clone(),
                policy: closed.policy.clone(),
                outbound: closed.outbound.clone(),
                network: FlowNetwork::Udp,
                status: closed.status,
                latency_ms: closed.latency_ms,
                detail: closed.detail.clone(),
            });
        }

        candidates.sort_by(|a, b| {
            a.ended_at
                .cmp(&b.ended_at)
                .then_with(|| a.started_at.cmp(&b.started_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut out = Vec::with_capacity(DIAG_MAX_BATCH_SIZE.min(candidates.len()));
        let mut payload_bytes = r#"{"connections":[]}"#.len();

        for sample in candidates {
            if out.len() >= DIAG_MAX_BATCH_SIZE {
                break;
            }
            if self.seen_ids.contains(&sample.id) {
                continue;
            }
            let item_len = match serde_json::to_string(&sample) {
                Ok(encoded) => encoded.len() + usize::from(!out.is_empty()),
                Err(_) => {
                    self.seen_ids.insert(sample.id);
                    continue;
                }
            };
            if payload_bytes + item_len > DIAG_MAX_PAYLOAD_BYTES {
                if out.is_empty() {
                    self.seen_ids.insert(sample.id);
                    continue;
                }
                break;
            }
            payload_bytes += item_len;
            self.seen_ids.insert(sample.id.clone());
            out.push(sample);
        }

        out
    }
}

// ---------------------------------------------------------------------------
// Local Bounded Flow Collector (TCP + UDP)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FlowCollector {
    tunnel_id: Option<usize>,
    last_newest_closed_id: Option<u128>,
    last_newest_closed_udp_id: Option<u128>,
    pending_closed: VecDeque<FlowRow>,
    seen_closed: SeenFlowIds,
    had_overflow: bool,
}

impl FlowCollector {
    fn reset(&mut self) {
        self.tunnel_id = None;
        self.last_newest_closed_id = None;
        self.last_newest_closed_udp_id = None;
        self.pending_closed.clear();
        self.seen_closed.clear();
        self.had_overflow = false;
    }

    fn reset_for_tunnel(&mut self, tunnel_id: usize) {
        self.reset();
        self.tunnel_id = Some(tunnel_id);
    }

    fn push_pending_closed(&mut self, row: FlowRow) {
        self.pending_closed.push_back(row);
        if self.pending_closed.len() > FLOW_CLOSED_BUFFER_CAPACITY {
            self.pending_closed.pop_front();
            self.had_overflow = true;
        }
    }

    fn ingest_closed_details(
        &mut self,
        tunnel_id: usize,
        details_newest_first: &[ConnectionDetail],
    ) -> usize {
        if self.tunnel_id != Some(tunnel_id) {
            self.reset_for_tunnel(tunnel_id);
        }
        if details_newest_first.is_empty() {
            return 0;
        }

        let new_slice = match self.last_newest_closed_id {
            Some(last_id) => {
                if details_newest_first[0].info.id.as_u128() == last_id {
                    return 0;
                }
                match details_newest_first
                    .iter()
                    .position(|d| d.info.id.as_u128() == last_id)
                {
                    Some(pos) => &details_newest_first[..pos],
                    None => {
                        if details_newest_first.len() >= RECENTLY_CLOSED_CAPACITY {
                            self.had_overflow = true;
                        }
                        details_newest_first
                    }
                }
            }
            None => {
                if details_newest_first.len() >= RECENTLY_CLOSED_CAPACITY {
                    self.had_overflow = true;
                }
                details_newest_first
            }
        };

        self.last_newest_closed_id = Some(details_newest_first[0].info.id.as_u128());

        for detail in new_slice.iter().rev() {
            if !detail.closed || detail.info.metadata.is_internal() {
                continue;
            }
            let id = detail.info.id.as_u128();
            if self.seen_closed.contains(&id) {
                continue;
            }
            self.seen_closed.insert(id, FLOW_SEEN_CLOSED_CAPACITY);

            let Some(raw_ended_at) = detail
                .end
                .as_deref()
                .and_then(parse_rfc3339_to_unix_ms)
                .and_then(|v| u64::try_from(v).ok())
            else {
                continue;
            };
            let notes = detail.notes.get().or_else(|| detail.info.counters.notes());
            if let Some(row) = flow_row_from_info(&detail.info, notes, raw_ended_at.max(1)) {
                self.push_pending_closed(row);
            }
        }

        new_slice.len()
    }

    fn ingest_closed_udp(
        &mut self,
        tunnel_id: usize,
        udp_closed_newest_first: &[UdpClosedFlow],
    ) -> usize {
        if self.tunnel_id != Some(tunnel_id) {
            self.reset_for_tunnel(tunnel_id);
        }
        if udp_closed_newest_first.is_empty() {
            return 0;
        }

        let new_slice = match self.last_newest_closed_udp_id {
            Some(last_id) => {
                if udp_closed_newest_first[0].id_u128 == last_id {
                    return 0;
                }
                match udp_closed_newest_first
                    .iter()
                    .position(|f| f.id_u128 == last_id)
                {
                    Some(pos) => &udp_closed_newest_first[..pos],
                    None => {
                        if udp_closed_newest_first.len() >= UDP_RECENTLY_CLOSED_CAPACITY {
                            self.had_overflow = true;
                        }
                        udp_closed_newest_first
                    }
                }
            }
            None => {
                if udp_closed_newest_first.len() >= UDP_RECENTLY_CLOSED_CAPACITY {
                    self.had_overflow = true;
                }
                udp_closed_newest_first
            }
        };

        self.last_newest_closed_udp_id = Some(udp_closed_newest_first[0].id_u128);

        for closed in new_slice.iter().rev() {
            if self.seen_closed.contains(&closed.id_u128) {
                continue;
            }
            self.seen_closed
                .insert(closed.id_u128, FLOW_SEEN_CLOSED_CAPACITY);
            self.push_pending_closed(closed.to_flow_row());
        }

        new_slice.len()
    }

    fn collect_snapshot(
        &mut self,
        tunnel: &Tunnel,
        udp: &Mutex<UdpFlowTracker>,
    ) -> (u64, Vec<FlowRow>, bool) {
        let stats = tunnel.statistics();
        let tunnel_id = Arc::as_ptr(stats) as usize;
        // Read active BEFORE closed so transitions deduplicate against seen_closed.
        let active = stats.active_connections();
        let closed = stats.recently_closed();
        let (udp_active, udp_closed, udp_overflow) = udp.lock().snapshot_for_tunnel(tunnel_id);
        self.collect_from_sources(
            tunnel_id,
            &active,
            &closed,
            &udp_active,
            &udp_closed,
            udp_overflow,
        )
    }

    fn collect_from_sources(
        &mut self,
        tunnel_id: usize,
        active_infos: &[ConnectionInfo],
        closed_newest_first: &[ConnectionDetail],
        udp_active_rows: &[FlowRow],
        udp_closed_newest_first: &[UdpClosedFlow],
        udp_active_overflow: bool,
    ) -> (u64, Vec<FlowRow>, bool) {
        self.ingest_closed_details(tunnel_id, closed_newest_first);
        self.ingest_closed_udp(tunnel_id, udp_closed_newest_first);
        if udp_active_overflow {
            self.had_overflow = true;
        }

        let mut active_rows = Vec::with_capacity(active_infos.len() + udp_active_rows.len());
        let mut active_tcp: u64 = 0;

        for info in active_infos {
            // meow lists UDP dials here too, under ids of its own. The tracker's rows
            // are the ones that carry the rule and turn into history.
            if info.metadata.network == Network::Udp {
                continue;
            }
            if info.metadata.is_internal() || self.seen_closed.contains(&info.id.as_u128()) {
                continue;
            }
            if let Some(row) = flow_row_from_info(info, info.counters.notes(), 0) {
                if row.network == FlowNetwork::Tcp {
                    active_tcp = active_tcp.saturating_add(1);
                }
                active_rows.push(row);
            }
        }

        for row in udp_active_rows {
            if let Ok(uuid) = Uuid::parse_str(&row.id)
                && self.seen_closed.contains(&uuid.as_u128())
            {
                continue;
            }
            active_rows.push(row.clone());
        }

        // Deterministic ordering: newest active flows first.
        active_rows.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        let pending_len = self.pending_closed.len();
        let closed_reserve = if active_rows.len().saturating_add(pending_len)
            > FLOW_MAX_ROWS_PER_CALL
            && pending_len > 0
        {
            pending_len.min(FLOW_RESERVED_CLOSED_SLOTS)
        } else {
            0
        };
        let active_quota = FLOW_MAX_ROWS_PER_CALL.saturating_sub(closed_reserve);
        let mut active_sampled = active_rows.len() > active_quota;

        let mut flows = Vec::with_capacity(
            FLOW_MAX_ROWS_PER_CALL.min(active_rows.len().saturating_add(pending_len)),
        );
        let mut payload_bytes = r#"{"activeTcp":0,"flows":[],"partial":false}"#.len() + 20;

        for row in active_rows.into_iter().take(active_quota) {
            let item_len = match serde_json::to_string(&row) {
                Ok(encoded) => encoded.len() + usize::from(!flows.is_empty()),
                Err(_) => continue,
            };
            if payload_bytes + item_len > FLOW_MAX_PAYLOAD_BYTES {
                active_sampled = true;
                break;
            }
            payload_bytes += item_len;
            flows.push(row);
        }

        while flows.len() < FLOW_MAX_ROWS_PER_CALL {
            let Some(row) = self.pending_closed.back() else {
                break;
            };
            let item_len = match serde_json::to_string(row) {
                Ok(encoded) => encoded.len() + usize::from(!flows.is_empty()),
                Err(_) => {
                    self.pending_closed.pop_back();
                    continue;
                }
            };
            if payload_bytes + item_len > FLOW_MAX_PAYLOAD_BYTES {
                if flows.is_empty() {
                    self.pending_closed.pop_back();
                    self.had_overflow = true;
                    continue;
                }
                break;
            }
            if let Some(popped) = self.pending_closed.pop_back() {
                payload_bytes += item_len;
                flows.push(popped);
            }
        }

        let partial = self.had_overflow || active_sampled;
        self.had_overflow = false;
        (active_tcp, flows, partial)
    }
}

// ---------------------------------------------------------------------------
// Privacy Sanitization & Truthful Outcome Classification
// ---------------------------------------------------------------------------

fn connection_chain_and_leaf_type(
    adapter: &dyn ProxyAdapter,
    metadata: &Metadata,
) -> (Vec<String>, AdapterType) {
    let mut chain = vec![adapter.name().to_string()];
    let mut leaf_type = adapter.adapter_type();
    let mut next = adapter.unwrap_proxy(metadata, false);
    for _ in 0..MAX_ROUTE_HOPS {
        let Some(hop) = next else {
            break;
        };
        chain.push(hop.name().to_string());
        leaf_type = hop.adapter_type();
        next = hop.unwrap_proxy(metadata, false);
    }
    chain.reverse();
    (chain, leaf_type)
}

fn is_blocked_adapter_type(adapter_type: AdapterType) -> bool {
    matches!(
        adapter_type,
        AdapterType::Reject | AdapterType::RejectDrop | AdapterType::PassRule
    )
}

fn is_blocked_outbound_name(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_uppercase().as_str(),
        "REJECT" | "REJECT-DROP" | "PASS-RULE"
    )
}

fn is_blocked_chain(chains: &[Arc<str>]) -> bool {
    chains
        .first()
        .is_some_and(|leaf| is_blocked_outbound_name(leaf))
}

fn note_texts_indicate_blocked(texts: &[String]) -> bool {
    texts.iter().any(|text| {
        text.starts_with("Dialing ")
            && (text.ends_with(" (Reject)")
                || text.ends_with(" (RejectDrop)")
                || text.ends_with(" (PassRule)"))
    })
}

fn classify_connection_outcome(
    network: FlowNetwork,
    chains: &[Arc<str>],
    notes: Option<&ConnNotes>,
    closed: bool,
) -> (FlowStatus, Option<u64>) {
    let texts = notes.map(ConnNotes::texts);
    let texts_slice = texts.as_deref().unwrap_or(&[]);

    if is_blocked_chain(chains) || note_texts_indicate_blocked(texts_slice) {
        return (FlowStatus::Blocked, None);
    }

    let latency_ms = if network == FlowNetwork::Tcp {
        texts_slice.iter().find_map(|text| {
            text.strip_prefix("Connected in ")
                .and_then(|rest| rest.strip_suffix(" ms"))
                .and_then(|digits| digits.parse::<u64>().ok())
        })
    } else {
        None
    };

    if !closed {
        return (FlowStatus::Active, latency_ms);
    }

    let mut outcome: Option<FlowStatus> = None;
    for text in texts_slice {
        if let Some(rest) = text.strip_prefix("Failed after ") {
            let err_part = rest.split_once(": ").map(|(_, err)| err).unwrap_or(rest);
            outcome = Some(if is_timeout_text(err_part) {
                FlowStatus::Timeout
            } else {
                FlowStatus::Failed
            });
        } else if let Some(err_part) = text.strip_prefix("Writing the buffered request failed: ") {
            outcome = Some(if is_timeout_text(err_part) {
                FlowStatus::Timeout
            } else {
                FlowStatus::Failed
            });
        } else if let Some(err_part) = text.strip_prefix("Ended with an error: ") {
            outcome = Some(if is_timeout_text(err_part) {
                FlowStatus::Timeout
            } else {
                FlowStatus::Failed
            });
        } else if text.starts_with("Closed: ") || text == "Closed by the API or a config reload" {
            outcome = Some(FlowStatus::Closed);
        }
    }

    (outcome.unwrap_or(FlowStatus::Closed), latency_ms)
}

fn sanitize_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b':' | b'/' | b'?' | b'#' | b'@' | b'%' | b'\\' | b'[' | b']'
            )
    }) {
        return None;
    }

    let lowered = raw.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }

    let mut has_alpha = false;
    let mut all_numeric_or_hex = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
        {
            return None;
        }
        let is_hex = label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let is_digits = label.bytes().all(|b| b.is_ascii_digit());
        if !is_hex && !is_digits {
            all_numeric_or_hex = false;
        }
        for b in label.bytes() {
            if b.is_ascii_lowercase() {
                has_alpha = true;
            } else if !b.is_ascii_digit() && b != b'-' {
                return None;
            }
        }
    }
    if !has_alpha || all_numeric_or_hex {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_ip_cidr(s: &str) -> bool {
    let Some((ip_part, prefix_part)) = s.split_once('/') else {
        return false;
    };
    ip_part.parse::<IpAddr>().is_ok() && prefix_part.parse::<u8>().is_ok()
}

fn is_bracketed_ip(s: &str) -> bool {
    s.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|inner| inner.parse::<IpAddr>().is_ok())
}

fn sanitize_label(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.contains("://") || trimmed.contains('@') {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok()
        || trimmed.parse::<SocketAddr>().is_ok()
        || is_bracketed_ip(trimmed)
        || is_ip_cidr(trimmed)
    {
        return None;
    }
    let capped: String = trimmed.chars().take(MAX_LABEL_CHARS).collect();
    let final_label = capped.trim();
    if final_label.is_empty()
        || final_label.parse::<IpAddr>().is_ok()
        || final_label.parse::<SocketAddr>().is_ok()
        || is_bracketed_ip(final_label)
        || is_ip_cidr(final_label)
    {
        None
    } else {
        Some(final_label.to_string())
    }
}

fn format_outbound_label(raw: &str) -> Option<String> {
    let label = sanitize_label(raw)?;
    match label.to_ascii_uppercase().as_str() {
        "DIRECT" | "COMPATIBLE" => Some("直连".to_string()),
        "REJECT" | "REJECT-DROP" | "PASS-RULE" => Some("拦截".to_string()),
        _ => Some(label),
    }
}

fn format_rule_label(rule_type: &str, rule_payload: &str) -> String {
    let trimmed = rule_type.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "RULE-SET" => sanitize_label(rule_payload).unwrap_or_else(|| "规则组".to_string()),
        "MATCH" | "FINAL" | "" => "默认".to_string(),
        "DIRECT" => "直连".to_string(),
        "GLOBAL" => "全局".to_string(),
        "DOMAIN" => "完整域名".to_string(),
        "DOMAIN-SUFFIX" => "域名后缀".to_string(),
        "DOMAIN-KEYWORD" => "域名关键词".to_string(),
        "DOMAIN-WILDCARD" => "域名通配".to_string(),
        "DOMAIN-REGEX" => "域名正则".to_string(),
        "GEOSITE" => "站点分组".to_string(),
        "GEOIP" | "SRC-GEOIP" => "国家地区".to_string(),
        "IP-CIDR" | "SRC-IP-CIDR" => "IPv4 规则".to_string(),
        "IP-CIDR6" => "IPv6 规则".to_string(),
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => "IP 后缀".to_string(),
        "IP-ASN" | "SRC-IP-ASN" => "ASN 规则".to_string(),
        "DST-PORT" | "SRC-PORT" | "IN-PORT" => "端口规则".to_string(),
        "NETWORK" => "协议规则".to_string(),
        "PROCESS-NAME" | "PROCESS-PATH" | "UID" => "应用规则".to_string(),
        "AND" | "OR" | "NOT" | "SUB-RULE" => "组合规则".to_string(),
        "DSCP" | "IN-NAME" | "IN-TYPE" | "IN-USER" => "入站规则".to_string(),
        _ => sanitize_label(trimmed).unwrap_or_else(|| "其他规则".to_string()),
    }
}

fn format_policy_and_outbound(chains: &[Arc<str>], rule: &str) -> (String, String) {
    let outbound = chains
        .first()
        // A longer chain was cut before its leaf.
        .filter(|_| chains.len() <= MAX_ROUTE_HOPS)
        .and_then(|hop| format_outbound_label(hop))
        .unwrap_or_else(|| "未知出口".to_string());
    let policy = if chains.len() >= 2 {
        chains
            .last()
            .and_then(|hop| format_outbound_label(hop))
            .unwrap_or_else(|| rule.to_string())
    } else {
        rule.to_string()
    };
    (policy, outbound)
}

fn format_policy_and_outbound_strs(chains: &[String], rule: &str) -> (String, String) {
    let outbound = chains
        .first()
        // A longer chain was cut before its leaf.
        .filter(|_| chains.len() <= MAX_ROUTE_HOPS)
        .and_then(|hop| format_outbound_label(hop))
        .unwrap_or_else(|| "未知出口".to_string());
    let policy = if chains.len() >= 2 {
        chains
            .last()
            .and_then(|hop| format_outbound_label(hop))
            .unwrap_or_else(|| rule.to_string())
    } else {
        rule.to_string()
    };
    (policy, outbound)
}

fn flow_row_from_info(
    info: &ConnectionInfo,
    notes: Option<&ConnNotes>,
    ended_at: u64,
) -> Option<FlowRow> {
    if info.metadata.is_internal() {
        return None;
    }
    let started_at = parse_rfc3339_to_unix_ms(&info.start).and_then(|v| u64::try_from(v).ok())?;
    let closed = ended_at > 0;
    let final_ended_at = if closed {
        ended_at.max(started_at).max(1)
    } else {
        0
    };
    let domain = sanitize_domain(&info.metadata.host)
        .or_else(|| sanitize_domain(&info.metadata.sniff_host))
        .unwrap_or_default();
    let rule = format_rule_label(&info.rule, &info.rule_payload);
    let (policy, outbound) = format_policy_and_outbound(&info.chains, &rule);
    let uploaded = u64::try_from(info.counters.upload_bytes().max(0)).unwrap_or(0);
    let downloaded = u64::try_from(info.counters.download_bytes().max(0)).unwrap_or(0);
    let network = FlowNetwork::from(info.metadata.network);
    let (status, latency_ms) = classify_connection_outcome(network, &info.chains, notes, closed);
    let detail = flow_detail::tcp_detail(
        &TcpFlow {
            metadata: &info.metadata,
            chains: &info.chains,
            notes,
            closed,
            blocked: status == FlowStatus::Blocked,
            uploaded,
            downloaded,
        },
    );

    Some(FlowRow {
        id: info.id.to_string(),
        started_at,
        ended_at: final_ended_at,
        domain,
        route: flow_detail::route(info.chains.iter().map(AsRef::as_ref)),
        rule,
        policy,
        outbound,
        uploaded,
        downloaded,
        count: 1,
        network,
        status,
        latency_ms,
        detail,
    })
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

fn floor_to_second(ms: i64) -> i64 {
    ms.div_euclid(1000) * 1000
}

fn parse_rfc3339_to_unix_ms(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year = parse_digits(&bytes[0..4])? as i64;
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])? as i64;
    let minute = parse_digits(&bytes[14..16])? as i64;
    let second_raw = parse_digits(&bytes[17..19])? as i64;

    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second_raw)
    {
        return None;
    }
    let second = second_raw.min(59);
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }

    let mut idx = 19;
    let mut millis: i64 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        let mut scale = 100i64;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            if scale > 0 {
                millis += i64::from(bytes[idx] - b'0') * scale;
                scale /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }

    let tz_offset_secs: i64 = match *bytes.get(idx)? {
        b'Z' | b'z' => {
            if idx + 1 != bytes.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            if idx + 6 != bytes.len() || bytes[idx + 3] != b':' {
                return None;
            }
            let tz_h = parse_digits(&bytes[idx + 1..idx + 3])? as i64;
            let tz_m = parse_digits(&bytes[idx + 4..idx + 6])? as i64;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let total = tz_h * 3600 + tz_m * 60;
            if sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month as i64, day as i64);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn parse_digits(slice: &[u8]) -> Option<u32> {
    let mut acc: u32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::DnsMode;
    use meow_common::conn_notes::NoteKind;
    use meow_dns::Resolver;
    use meow_proxy::{DirectAdapter, RejectAdapter};
    use meow_trie::DomainTrie;

    fn test_tunnel() -> Tunnel {
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            false,
        ));
        let tunnel = Tunnel::new(resolver);
        tunnel.set_connection_notes(true);
        tunnel
    }

    #[test]
    fn sanitize_domain_rejects_ips_urls_and_control_chars() {
        assert_eq!(
            sanitize_domain("API.Example.COM."),
            Some("api.example.com".to_string())
        );
        assert_eq!(sanitize_domain("1.1.1.1"), None);
        assert_eq!(sanitize_domain("::1"), None);
        assert_eq!(sanitize_domain("https://example.com/path"), None);
        assert_eq!(sanitize_domain("user@example.com"), None);
        assert_eq!(sanitize_domain("example.com:443"), None);
        assert_eq!(sanitize_domain("0x7f.0x00.0x00.0x01"), None);
        assert_eq!(sanitize_domain("bad\nhost.com"), None);
    }

    #[test]
    fn diagnostics_is_opt_in_and_does_not_backfill_prior_udp_flows() {
        let tunnel = test_tunnel();
        let hub = TelemetryHub::new();
        let tid = Arc::as_ptr(tunnel.statistics()) as usize;
        hub.udp.lock().reset_for_tunnel(tid);
        hub.flows.lock().reset_for_tunnel(tid);

        let direct = DirectAdapter::new();
        let reject = RejectAdapter::new(false);

        // Flow 1 occurs while diagnostics is OFF.
        let meta1 = Metadata {
            network: Network::Udp,
            host: "before.example.com".into(),
            ..Default::default()
        };
        {
            let g = hub.start_udp_flow(
                &tunnel,
                &meta1,
                "DOMAIN-SUFFIX",
                "example.com",
                &direct,
                FlowDetail::default(),
            );
            g.add_upload(120);
            g.handle().add_download(340);
        }

        let s1 = hub.snapshot_status(&tunnel, false);
        assert!(s1.connections.is_empty(), "diagnostics off => empty connections");
        assert_eq!(s1.flows.len(), 1);
        assert_eq!(s1.flows[0].domain, "before.example.com");
        assert_eq!(s1.flows[0].uploaded, 120);
        assert_eq!(s1.flows[0].downloaded, 340);
        assert_eq!(s1.flows[0].network, FlowNetwork::Udp);
        assert_eq!(s1.flows[0].status, FlowStatus::Closed);
        assert_eq!(s1.flows[0].latency_ms, None);

        // Enable diagnostics: Flow 1 must NOT be backfilled.
        let s2 = hub.snapshot_status(&tunnel, true);
        assert!(s2.connections.is_empty(), "prior flow must not backfill");

        // Flow 2 occurs AFTER diagnostics is enabled (blocked).
        let meta2 = Metadata {
            network: Network::Udp,
            host: "blocked.example.org".into(),
            ..Default::default()
        };
        hub.record_immediate_udp_outcome(
            &tunnel,
            &meta2,
            "RULE-SET",
            "ads",
            &reject,
            now_unix_ms_u64(),
            FlowStatus::Blocked,
            FlowDetail::default(),
        );

        let s3 = hub.snapshot_status(&tunnel, true);
        assert_eq!(s3.connections.len(), 1);
        assert_eq!(s3.connections[0].domain, "blocked.example.org");
        assert_eq!(s3.connections[0].rule, "ads");
        assert_eq!(s3.connections[0].outbound, "拦截");
        assert_eq!(s3.connections[0].status, FlowStatus::Blocked);
        assert_eq!(s3.connections[0].latency_ms, None);

        // Opt-out clears immediately.
        let s4 = hub.snapshot_status(&tunnel, false);
        assert!(s4.connections.is_empty());
    }

    #[test]
    fn tcp_notes_classify_truthful_latency_and_terminal_outcomes() {
        let notes = ConnNotes::new();
        notes.push(NoteKind::Dial, format_args!("Connected in 42 ms"));
        notes.push(NoteKind::Connection, format_args!("Closed: EOF"));
        let chains: Vec<Arc<str>> = vec![Arc::from("entry-a"), Arc::from("Auto")];
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &chains, Some(&notes), true),
            (FlowStatus::Closed, Some(42))
        );

        let err_notes = ConnNotes::new();
        err_notes.push(
            NoteKind::Dial,
            format_args!("Failed after 5000 ms: connect timeout"),
        );
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &chains, Some(&err_notes), true),
            (FlowStatus::Timeout, None)
        );

        let reject_chains: Vec<Arc<str>> = vec![Arc::from("REJECT")];
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &reject_chains, None, true),
            (FlowStatus::Blocked, None)
        );
    }

    #[test]
    fn flow_collector_flags_partial_on_ring_overflow() {
        let tunnel = test_tunnel();
        let hub = TelemetryHub::new();
        let tid = Arc::as_ptr(tunnel.statistics()) as usize;
        hub.udp.lock().reset_for_tunnel(tid);
        hub.flows.lock().reset_for_tunnel(tid);

        let direct = DirectAdapter::new();
        let now = now_unix_ms_u64();
        for i in 0..(UDP_RECENTLY_CLOSED_CAPACITY + 10) {
            let meta = Metadata {
                network: Network::Udp,
                host: format!("h{i}.example.com").into(),
                ..Default::default()
            };
            hub.record_immediate_udp_outcome(
                &tunnel,
                &meta,
                "MATCH",
                "",
                &direct,
                now,
                FlowStatus::Closed,
                FlowDetail::default(),
            );
        }

        let status = hub.snapshot_status(&tunnel, false);
        assert!(status.partial, "ring wrap must signal partial: true");
        assert!(status.flows.len() <= FLOW_MAX_ROWS_PER_CALL);
    }
}
