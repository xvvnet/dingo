//! Opt-in completed-connection diagnostics export, local-only flow statistics,
//! and tracked SOCKS5 UDP mixed-listener overlay for Dingo.
//!
//! Designed as a zero-dependency overlay module for upstream `meow-ios-ffi`
//! (copy into `meow-ios-ffi/src/dingo_diagnostics.rs` and declare
//! `mod dingo_diagnostics;` in `meow-ios-ffi/src/lib.rs` — do not overwrite
//! upstream's existing `src/diagnostics.rs`).
//!
//! Separation & privacy invariants:
//! - Opt-in server diagnostics (`dingo_enable_diagnostics` /
//!   `dingo_recent_diagnostics`) are completely separate from local UI flow
//!   statistics (`dingo_recent_flows`):
//!   - Diagnostics default OFF and return `{"connections":[]}` unless
//!     explicitly enabled via `dingo_enable_diagnostics(1)`.
//!   - Enabling diagnostics establishes an enable-time boundary and snapshots
//!     pre-existing active/closed TCP and UDP IDs so earlier connections are
//!     never backfilled. Opt-out resets diagnostics state immediately.
//!   - Diagnostics export only ended TCP/UDP user connections with valid bare
//!     ASCII hostnames and allowlisted sanitized fields
//!     `{id, startedAt, endedAt, domain, uploaded, downloaded, route, rule,
//!       policy, outbound, network, status, latencyMs, detail}`
//!     (at most 32 records, <= 60 KiB, status never `"active"`).
//! - Local flow statistics (`dingo_recent_flows`) operate independently of
//!   reporting and diagnostics opt-in:
//!   - Reuse meow's live `ConnectionInfo` table and bounded `recently_closed`
//!     ring for TCP, paired with a bounded in-process `UdpFlowTracker` fed by
//!     the tracked mixed-listener `SOCKS5 UDP ASSOCIATE` path for UDP.
//!   - Drained incrementally by a Weak-gated adaptive background sampler and on
//!     each IPC read so short-lived flows survive high churn.
//!   - Return `{"activeTcp":N,"flows":[...],"partial":bool}` with cumulative
//!     per-connection byte counters keyed by stable UUID, bounded to at most
//!     128 rows and 192 KiB per call. `activeTcp` strictly counts live user TCP
//!     connections.
//!   - Signal `partial: true` whenever upstream/UDP ring wrap, active cap hit,
//!     pending-buffer overflow, or active-flow sampling occurs.
//!   - Derive `status` and `latencyMs` truthfully from `ConnNotes` (TCP) and
//!     actual `dial_udp`/relay outcomes (UDP): never invent latency or infer
//!     success; blocked/failed/timeout/UDP flows emit `latencyMs: null` unless
//!     a real TCP dial succeeded prior to a relay error/timeout.
//!   - `detail` (`meow_config::flow_detail`) adds only enums, the destination
//!     port, a fixed protocol identifier and sanitized group/node names, each
//!     omitted when it was not observed.
//!   - Never expose raw `notes`, error strings, raw IP/CIDR literals, URLs, query strings, process names/paths, rule match patterns (other
//!     than sanitized `RULE-SET` names), YAML, or config secrets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_int};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meow_common::atomic::AtomicU;
use meow_common::conn_notes::ConnNotes;
use meow_common::{
    is_valid_host, metadata_ip_literal, AdapterType, AuthConfig, ConnType, ErrorBackoff, MeowError,
    Metadata, Network, ProxyAdapter,
};
use meow_config::flow_detail::{
    self, is_timeout_text, udp_app_protocol, udp_dial_failure, watch_udp_dial, AppProtocol,
    Failure, FlowDetail, ObservedStream, Reason, Stage, TcpFlow, UdpDetail, MAX_ROUTE_HOPS,
};
use meow_listener::{http_proxy, SnifferRuntime, DEFAULT_HANDSHAKE_TIMEOUT};
use meow_tunnel::statistics::{ConnectionDetail, ConnectionInfo, RECENTLY_CLOSED_CAPACITY};
use meow_tunnel::{route_inbound_tcp, MatchedRule, ResolvedTarget, Tunnel, TunnelInner, UsingProxy};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, error, info, warn};

// Diagnostics limits (opt-in server export).
const MAX_BATCH_SIZE: usize = 32;
const MAX_PAYLOAD_BYTES: usize = 60 * 1024;
const MAX_ROUTE_LABEL_CHARS: usize = 64;
const SEEN_ID_CAPACITY: usize = 2048;
const EMPTY_PAYLOAD: &str = r#"{"connections":[]}"#;

// Local flow statistics limits (host IPC + live stream, never written to disk).
const FLOW_MAX_ROWS_PER_CALL: usize = 128;
const FLOW_RESERVED_CLOSED_SLOTS: usize = 32;
const FLOW_MAX_PAYLOAD_BYTES: usize = 192 * 1024;
const FLOW_CLOSED_BUFFER_CAPACITY: usize = 2048;
const FLOW_SEEN_CLOSED_CAPACITY: usize = 4096;
const FLOW_SAMPLER_IDLE_MS: u64 = 1000;
const FLOW_SAMPLER_ACTIVE_MS: u64 = 100;
const FLOW_SAMPLER_BURST_MS: u64 = 25;
const FLOW_SAMPLER_BURST_THRESHOLD: usize = 32;
const FLOW_SAMPLER_IDLE_TICKS: u8 = 10;
const EMPTY_FLOWS_PAYLOAD: &str = r#"{"activeTcp":0,"flows":[],"partial":false}"#;

// Bounded UDP flow tracker limits (mirrors TCP ring & caps memory under churn).
const UDP_ACTIVE_CAPACITY: usize = 2048;
const UDP_RECENTLY_CLOSED_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum FlowNetwork {
    Tcp,
    Udp,
}

impl From<Network> for FlowNetwork {
    fn from(net: Network) -> Self {
        match net {
            Network::Tcp => FlowNetwork::Tcp,
            Network::Udp => FlowNetwork::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum FlowStatus {
    Active,
    Closed,
    Blocked,
    Failed,
    Timeout,
}

const UDP_OUTCOME_CLOSED: u8 = 0;
const UDP_OUTCOME_FAILED: u8 = 1;
const UDP_OUTCOME_TIMEOUT: u8 = 2;
const UDP_OUTCOME_BLOCKED: u8 = 3;

impl FlowStatus {
    fn to_udp_outcome_code(self) -> u8 {
        match self {
            FlowStatus::Closed | FlowStatus::Active => UDP_OUTCOME_CLOSED,
            FlowStatus::Failed => UDP_OUTCOME_FAILED,
            FlowStatus::Timeout => UDP_OUTCOME_TIMEOUT,
            FlowStatus::Blocked => UDP_OUTCOME_BLOCKED,
        }
    }

    fn from_udp_outcome_code(code: u8) -> Self {
        match code {
            UDP_OUTCOME_FAILED => FlowStatus::Failed,
            UDP_OUTCOME_TIMEOUT => FlowStatus::Timeout,
            UDP_OUTCOME_BLOCKED => FlowStatus::Blocked,
            _ => FlowStatus::Closed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticConnection {
    id: String,
    started_at: i64,
    ended_at: i64,
    domain: String,
    uploaded: u64,
    downloaded: u64,
    route: Vec<String>,
    rule: String,
    policy: String,
    outbound: String,
    network: FlowNetwork,
    status: FlowStatus,
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<FlowDetail>,
}

#[derive(Debug, Serialize)]
struct DiagnosticsPayload {
    connections: Vec<DiagnosticConnection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct FlowRow {
    id: String,
    started_at: u64,
    ended_at: u64,
    domain: String,
    /// The whole chain, leaf first like [`DiagnosticConnection::route`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    route: Vec<String>,
    rule: String,
    policy: String,
    outbound: String,
    uploaded: u64,
    downloaded: u64,
    count: u64,
    network: FlowNetwork,
    status: FlowStatus,
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<FlowDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct FlowsPayload {
    active_tcp: u64,
    flows: Vec<FlowRow>,
    partial: bool,
}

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
        if self.set.insert(id.clone()) {
            self.order.push_back(id);
            while self.order.len() > SEEN_ID_CAPACITY {
                if let Some(evicted) = self.order.pop_front() {
                    self.set.remove(&evicted);
                }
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

    fn insert(&mut self, id: u128, capacity: usize) {
        if self.set.insert(id) {
            self.order.push_back(id);
            while self.order.len() > capacity {
                if let Some(evicted) = self.order.pop_front() {
                    self.set.remove(&evicted);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

// ---------------------------------------------------------------------------
// Bounded In-Process UDP Flow Tracker (SOCKS5 UDP ASSOCIATE overlay)
// ---------------------------------------------------------------------------

struct UdpActiveFlow {
    id_u128: u128,
    id_str: String,
    tunnel_id: usize,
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
    fn add_upload(&self, bytes: u64) {
        if bytes > 0 {
            self.uploaded.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn add_download(&self, bytes: u64) {
        if bytes > 0 {
            self.downloaded.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn set_outcome(&self, status: FlowStatus) {
        let code = status.to_udp_outcome_code();
        if code != UDP_OUTCOME_CLOSED {
            // Preserve the first terminal error/timeout/blocked outcome rather
            // than overwriting it on cascade teardown.
            let _ = self.outcome.compare_exchange(
                UDP_OUTCOME_CLOSED,
                code,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    /// Record why the relay broke, for the row's status and its detail.
    fn fail(&self, err: &MeowError, writing: bool) {
        self.detail
            .fail(flow_detail::classify_relay_error(err, writing));
        self.set_outcome(classify_meow_error(err));
    }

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
    /// Newest-first bounded ring (mirrors upstream `Statistics::recently_closed`).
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

    fn snapshot_for_tunnel(
        &mut self,
        tunnel_id: usize,
    ) -> (Vec<FlowRow>, Vec<UdpClosedFlow>, bool) {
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

struct UdpFlowGuard {
    flow: Arc<UdpActiveFlow>,
    tracked: bool,
}

impl UdpFlowGuard {
    fn start(flow: Arc<UdpActiveFlow>) -> Self {
        let tracked = udp_tracker().lock().begin_active(Arc::clone(&flow));
        Self { flow, tracked }
    }

    fn handle(&self) -> Arc<UdpActiveFlow> {
        Arc::clone(&self.flow)
    }

    fn add_upload(&self, bytes: u64) {
        self.flow.add_upload(bytes);
    }
}

impl Drop for UdpFlowGuard {
    fn drop(&mut self) {
        if self.tracked {
            let ended_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(1);
            udp_tracker()
                .lock()
                .finish_active(self.flow.tunnel_id, self.flow.id_u128, ended_at);
        }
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
    fn set_enabled(&mut self, enable: bool, tunnel: Option<&Tunnel>, now_ms: i64) {
        if !enable {
            // Do NOT disable `tunnel.set_connection_notes` here: the bounded
            // `recently_closed` ring is also used by local-only flow statistics
            // (`dingo_recent_flows`), which must keep working independent of
            // server diagnostics opt-in. Diagnostics export is strictly gated
            // by `self.enabled` and cleared here.
            self.enabled = false;
            self.enabled_since_ms = None;
            self.tunnel_id = None;
            self.seen_ids.clear();
            return;
        }

        let current_tid = tunnel.map(|t| Arc::as_ptr(t.statistics()) as usize);
        let was_enabled = self.enabled;
        let tunnel_changed = current_tid.is_some() && current_tid != self.tunnel_id;
        let boundary = floor_to_second(now_ms);

        if !was_enabled {
            self.enabled = true;
            self.enabled_since_ms = Some(boundary);
            self.seen_ids.clear();
        } else if tunnel_changed && self.tunnel_id.is_some() {
            // A fresh engine Tunnel instance replaced a previous one while enabled:
            // re-establish the boundary so pre-existing records on the new tunnel are skipped.
            self.enabled_since_ms = Some(boundary);
            self.seen_ids.clear();
        }

        if let Some(t) = tunnel {
            t.set_connection_notes(true);
            if !was_enabled || tunnel_changed {
                let tid = Arc::as_ptr(t.statistics()) as usize;
                // Snapshot pre-existing active and closed TCP & UDP connection IDs
                // so flows created prior to opt-in (even within the same truncated
                // second) are never exported.
                for detail in t.statistics().recently_closed() {
                    self.seen_ids.insert(detail.info.id.to_string());
                }
                for active in t.statistics().active_connections() {
                    self.seen_ids.insert(active.id.to_string());
                }
                let (udp_active_ids, udp_closed) = {
                    let guard = udp_tracker().lock();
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

    fn collect_recent(&mut self, tunnel: Option<&Tunnel>) -> Vec<DiagnosticConnection> {
        if !self.enabled {
            return Vec::new();
        }
        let Some(t) = tunnel else {
            return Vec::new();
        };
        let tid = Arc::as_ptr(t.statistics()) as usize;
        let closed_tcp = t.statistics().recently_closed();
        let closed_udp = udp_tracker().lock().recently_closed_for_tunnel(tid);
        self.collect_from_sources(&closed_tcp, &closed_udp)
    }

    #[cfg(test)]
    fn collect_from_details(
        &mut self,
        details_newest_first: &[ConnectionDetail],
    ) -> Vec<DiagnosticConnection> {
        self.collect_from_sources(details_newest_first, &[])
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
            if !detail.closed {
                continue;
            }
            if detail.info.metadata.is_internal() {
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

            if let Some(boundary) = self.enabled_since_ms {
                if started_at < boundary || ended_at < boundary {
                    self.seen_ids.insert(id);
                    continue;
                }
            }

            let domain = sanitize_domain(&detail.info.metadata.host)
                .or_else(|| sanitize_domain(&detail.info.metadata.sniff_host));
            let Some(domain) = domain else {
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
            let flow_detail = flow_detail::tcp_detail(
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
                detail: flow_detail,
            });
        }

        for closed in udp_closed_newest_first.iter().rev() {
            if closed.status == FlowStatus::Active {
                continue;
            }
            if self.seen_ids.contains(&closed.id_str) {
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

            if let Some(boundary) = self.enabled_since_ms {
                if started_at < boundary || ended_at < boundary {
                    self.seen_ids.insert(closed.id_str.clone());
                    continue;
                }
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

        // Preserve chronological oldest-first order across TCP and UDP batches.
        candidates.sort_by(|a, b| {
            a.ended_at
                .cmp(&b.ended_at)
                .then_with(|| a.started_at.cmp(&b.started_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut out = Vec::with_capacity(MAX_BATCH_SIZE.min(candidates.len()));
        // Account for outer `{"connections":[...]}` wrapper.
        let mut payload_bytes = EMPTY_PAYLOAD.len();

        for sample in candidates {
            if out.len() >= MAX_BATCH_SIZE {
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

            if payload_bytes + item_len > MAX_PAYLOAD_BYTES {
                if out.is_empty() {
                    // Pathological single item exceeding budget: drop and mark seen.
                    self.seen_ids.insert(sample.id);
                    continue;
                }
                // Defer to the next poll without marking seen.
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
// Local-Only Bounded Flow Collector (TCP + UDP)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FlowCollector {
    tunnel_id: Option<usize>,
    /// Head UUID (index 0, newest, as 128-bit integer) observed on the previous
    /// scan of `Statistics::recently_closed()`, used to detect incremental
    /// deltas and upstream 256-entry ring wrap accurately.
    last_newest_closed_id: Option<u128>,
    /// Head UUID observed on the previous scan of `UdpFlowTracker::recently_closed`,
    /// used to detect incremental deltas and 256-entry UDP ring wrap accurately.
    last_newest_closed_udp_id: Option<u128>,
    /// Bounded FIFO of closed TCP/UDP flows awaiting delivery to host IPC
    /// (oldest at front, newest at back).
    pending_closed: VecDeque<FlowRow>,
    /// Bounded ring of closed TCP/UDP UUIDs already ingested so no connection is
    /// ever double-emitted across scans or active->closed transitions.
    seen_closed: SeenFlowIds,
    /// True if upstream/UDP `recently_closed` wrapped, UDP active cap hit, or
    /// `pending_closed` evicted entries since the previous IPC drain.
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

    /// Incrementally ingest newly closed entries from upstream's newest-first
    /// `recently_closed()` snapshot. Returns the count of newly observed raw
    /// closed records (used by the background sampler for adaptive cadence).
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

        let new_slice: &[ConnectionDetail] = match self.last_newest_closed_id {
            Some(last_id) => {
                if details_newest_first[0].info.id.as_u128() == last_id {
                    return 0;
                }
                match details_newest_first
                    .iter()
                    .position(|detail| detail.info.id.as_u128() == last_id)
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

        // Process oldest-first so `pending_closed` stays chronological (newest at back).
        for detail in new_slice.iter().rev() {
            if !detail.closed {
                continue;
            }
            if detail.info.metadata.is_internal() {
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
            let Some(row) = flow_row_from_info(&detail.info, notes, raw_ended_at.max(1)) else {
                continue;
            };

            self.push_pending_closed(row);
        }

        new_slice.len()
    }

    /// Incrementally ingest newly closed entries from `UdpFlowTracker`'s
    /// newest-first `recently_closed` ring.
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

        let new_slice: &[UdpClosedFlow] = match self.last_newest_closed_udp_id {
            Some(last_id) => {
                if udp_closed_newest_first[0].id_u128 == last_id {
                    return 0;
                }
                match udp_closed_newest_first
                    .iter()
                    .position(|closed| closed.id_u128 == last_id)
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

    fn collect_snapshot(&mut self, tunnel: Option<&Tunnel>) -> FlowsPayload {
        let Some(t) = tunnel else {
            self.reset();
            return FlowsPayload {
                active_tcp: 0,
                flows: Vec::new(),
                partial: false,
            };
        };
        let stats = t.statistics();
        let tunnel_id = Arc::as_ptr(stats) as usize;
        // Read active connections BEFORE recently_closed so a flow closing
        // between the two reads is deduplicated against `seen_closed` and
        // emitted once as closed with its final cumulative byte counters.
        let active = stats.active_connections();
        let closed = stats.recently_closed();
        let (udp_active, udp_closed, udp_overflow) =
            udp_tracker().lock().snapshot_for_tunnel(tunnel_id);
        self.collect_from_sources(
            tunnel_id,
            &active,
            &closed,
            &udp_active,
            &udp_closed,
            udp_overflow,
        )
    }

    #[cfg(test)]
    fn collect_from_parts(
        &mut self,
        tunnel_id: usize,
        active_infos: &[ConnectionInfo],
        closed_newest_first: &[ConnectionDetail],
    ) -> FlowsPayload {
        self.collect_from_sources(
            tunnel_id,
            active_infos,
            closed_newest_first,
            &[],
            &[],
            false,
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
    ) -> FlowsPayload {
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
            if info.metadata.is_internal() {
                continue;
            }
            if self.seen_closed.contains(&info.id.as_u128()) {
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
            if let Some(id_u128) = parse_uuid_u128(&row.id) {
                if self.seen_closed.contains(&id_u128) {
                    continue;
                }
            }
            active_rows.push(row.clone());
        }

        // Newest active flows first; break 1-second timestamp ties by highest traffic.
        active_rows.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| {
                    b.uploaded
                        .saturating_add(b.downloaded)
                        .cmp(&a.uploaded.saturating_add(a.downloaded))
                })
                .then_with(|| a.id.cmp(&b.id))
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
        // Reserve outer `{"activeTcp":<u64>,"flows":[...],"partial":false}` bytes.
        let mut payload_bytes = EMPTY_FLOWS_PAYLOAD.len() + 20;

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

        // Drain newest pending closed flows first so recent connections reach UI immediately;
        // any older closed flows remaining stay queued for the next poll without loss.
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

        FlowsPayload {
            active_tcp,
            flows,
            partial,
        }
    }
}

fn collector() -> &'static Mutex<DiagnosticsCollector> {
    static STATE: OnceLock<Mutex<DiagnosticsCollector>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(DiagnosticsCollector::default()))
}

fn flow_collector() -> &'static Mutex<FlowCollector> {
    static STATE: OnceLock<Mutex<FlowCollector>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(FlowCollector::default()))
}

fn udp_tracker() -> &'static Mutex<UdpFlowTracker> {
    static STATE: OnceLock<Mutex<UdpFlowTracker>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(UdpFlowTracker::default()))
}

/// Spawn a Weak-gated adaptive background sampler for `tunnel` inside the
/// engine tokio runtime so short-lived TCP and UDP flows are drained from
/// bounded 256-entry `recently_closed` rings into our bounded 2048-entry
/// buffer even under high connection churn.
///
/// Automatically exits as soon as `tunnel`'s `Statistics` Arc drops on engine stop.
pub(crate) fn spawn_flow_sampler(tunnel: &Tunnel) {
    let stats = tunnel.statistics();
    let tunnel_id = Arc::as_ptr(stats) as usize;
    udp_tracker().lock().reset_for_tunnel(tunnel_id);
    flow_collector().lock().reset_for_tunnel(tunnel_id);

    let weak_stats = Arc::downgrade(stats);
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
                let guard = udp_tracker().lock();
                (
                    guard.active_count_for_tunnel(tunnel_id),
                    guard.recently_closed_for_tunnel(tunnel_id),
                )
            };
            let new_closed = {
                let mut guard = flow_collector().lock();
                let n_tcp = guard.ingest_closed_details(tunnel_id, &closed_tcp);
                let n_udp = guard.ingest_closed_udp(tunnel_id, &closed_udp);
                n_tcp.saturating_add(n_udp)
            };

            if new_closed >= FLOW_SAMPLER_BURST_THRESHOLD {
                idle_ticks = 0;
                sleep_ms = FLOW_SAMPLER_BURST_MS;
            } else if new_closed > 0 || active_tcp > 0 || active_udp > 0 || traffic != last_traffic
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

/// Clear local flow collector and UDP flow tracker state when the engine stops
/// so no session flows survive across disconnects or engine restarts.
pub(crate) fn on_engine_stop() {
    udp_tracker().lock().reset();
    flow_collector().lock().reset();
}

// ---------------------------------------------------------------------------
// Tracked Mixed Listener (upstream HTTP + SOCKS5 CONNECT + tracked SOCKS5 UDP)
// ---------------------------------------------------------------------------

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_NO_AUTH: u8 = 0x00;
const SOCKS5_USER_PASS_AUTH: u8 = 0x02;
const SOCKS5_NO_ACCEPTABLE_METHODS: u8 = 0xFF;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_REP_SUCCESS: u8 = 0x00;
const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
const SOCKS5_UDP_NAT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const SOCKS5_UDP_SESSION_QUEUE: usize = 64;
const SOCKS5_UDP_MAX_SESSIONS: usize = 1024;

/// Mixed HTTP + SOCKS5 listener for `meow-ios-ffi` that delegates HTTP/HTTPS
/// verbatim to `meow_listener::http_proxy::handle_http`, routes SOCKS5 TCP
/// verbatim through `meow_tunnel::route_inbound_tcp`, and handles SOCKS5
/// `CMD UDP ASSOCIATE` with bounded, privacy-safe UDP flow tracking into
/// `UdpFlowTracker`.
pub(crate) async fn run_mixed_listener(
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    name: String,
    sniffer: Arc<SnifferRuntime>,
    auth: Arc<AuthConfig>,
    max_connections: usize,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind(listen_addr).await?;
    let bound_addr = listener.local_addr().unwrap_or(listen_addr);
    let sniffer = sniffer.is_enabled().then_some(sniffer);
    let auth = (!auth.credentials.is_empty()).then_some(auth);

    if max_connections == 0 {
        info!(
            "Mixed listener '{}' on {} (max_connections=unlimited)",
            name, bound_addr
        );
    } else {
        info!(
            "Mixed listener '{}' on {} (max_connections={})",
            name, bound_addr, max_connections
        );
    }

    let conn_limit: Option<Arc<Semaphore>> = (max_connections > 0).then(|| {
        Arc::new(Semaphore::new(max_connections))
    });
    let mut warned_saturated = false;
    let mut accept_backoff = ErrorBackoff::new();

    loop {
        let permit = if let Some(sem) = &conn_limit {
            let sem = Arc::clone(sem);
            if sem.available_permits() == 0 && !warned_saturated {
                warn!(
                    "Mixed listener '{}' saturated at {} concurrent connections; new clients will queue",
                    name, max_connections
                );
                warned_saturated = true;
            }
            match sem.acquire_owned().await {
                Ok(p) => {
                    if warned_saturated {
                        debug!("Mixed listener '{}' has free capacity again", name);
                        warned_saturated = false;
                    }
                    Some(p)
                }
                Err(_) => return Ok(()),
            }
        } else {
            None
        };

        let (stream, src_addr) = match listener.accept().await {
            Ok(v) => {
                accept_backoff.succeeded();
                v
            }
            Err(e) => {
                drop(permit);
                if accept_backoff.failed(&e).await {
                    error!("Mixed listener '{}' accept error: {}", name, e);
                } else {
                    debug!("Mixed listener '{}' accept error: {}", name, e);
                }
                continue;
            }
        };

        let tunnel = tunnel.clone();
        let sniffer = sniffer.clone();
        let name = name.clone();
        let port = bound_addr.port();
        let auth = auth.clone();
        tokio::spawn(async move {
            handle_mixed_connection(tunnel, stream, src_addr, sniffer, name, port, auth).await;
            drop(permit);
        });
    }
}

async fn handle_mixed_connection(
    tunnel: Tunnel,
    stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    port: u16,
    auth: Option<Arc<AuthConfig>>,
) {
    let mut peek = [0u8; 1];
    match tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, stream.peek(&mut peek)).await {
        Err(_) => {
            debug!("Protocol detection timed out for {src_addr}");
            return;
        }
        Ok(Ok(0)) => return,
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            debug!("Peek error: {}", e);
            return;
        }
    }

    if peek[0] == SOCKS5_VERSION {
        handle_socks5_tracked(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
        )
        .await;
    } else {
        http_proxy::handle_http(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            None,
        )
        .await;
    }
}

enum Socks5PostHandshake {
    Connect(Metadata),
    UdpAssociate {
        requested_ip: Option<IpAddr>,
        requested_port: u16,
        in_user: Option<String>,
    },
}

async fn handle_socks5_tracked(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
) {
    match handle_socks5_inner(
        &mut stream,
        src_addr,
        sniffer,
        auth,
        in_name,
        in_port,
    )
    .await
    {
        Ok(Socks5PostHandshake::Connect(metadata)) => {
            route_observed_tcp(tunnel, stream, metadata).await;
        }
        Ok(Socks5PostHandshake::UdpAssociate {
            requested_ip,
            requested_port,
            in_user,
        }) => {
            if let Err(e) = handle_udp_associate_tracked(
                tunnel,
                stream,
                src_addr,
                requested_ip,
                requested_port,
                &Metadata {
                    in_name: in_name.into(),
                    in_port,
                    in_user: in_user.as_deref().map(Into::into),
                    ..Default::default()
                },
            )
            .await
            {
                debug!("SOCKS5 UDP ASSOCIATE error from {}: {}", src_addr, e);
            }
        }
        Err(e) => debug!("SOCKS5 error from {}: {}", src_addr, e),
    }
}

async fn handle_socks5_inner(
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
) -> Result<Socks5PostHandshake, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + DEFAULT_HANDSHAKE_TIMEOUT;
    let mut header = [0u8; 2];
    read_exact_before(stream, &mut header, deadline).await?;
    if header[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version".into());
    }
    let nmethods = header[1] as usize;
    let mut methods_buf = [0u8; 255];
    read_exact_before(stream, &mut methods_buf[..nmethods], deadline).await?;
    let methods = &methods_buf[..nmethods];

    let in_user: Option<String> = if let Some(auth) = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()))
    {
        if !methods.contains(&SOCKS5_USER_PASS_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, SOCKS5_NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support username/password auth".into());
        }
        stream
            .write_all(&[SOCKS5_VERSION, SOCKS5_USER_PASS_AUTH])
            .await?;

        let mut sub_ver = [0u8; 1];
        read_exact_before(stream, &mut sub_ver, deadline).await?;
        if sub_ver[0] != 0x01 {
            return Err("invalid auth sub-negotiation version".into());
        }
        let mut ulen = [0u8; 1];
        read_exact_before(stream, &mut ulen, deadline).await?;
        let mut user_buf = [0u8; 255];
        read_exact_before(stream, &mut user_buf[..ulen[0] as usize], deadline).await?;
        let mut plen = [0u8; 1];
        read_exact_before(stream, &mut plen, deadline).await?;
        let mut pass_buf = [0u8; 255];
        read_exact_before(stream, &mut pass_buf[..plen[0] as usize], deadline).await?;
        let Ok(username) = std::str::from_utf8(&user_buf[..ulen[0] as usize]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 username encoding".into());
        };
        let Ok(password) = std::str::from_utf8(&pass_buf[..plen[0] as usize]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 password encoding".into());
        };
        if !auth.credentials.verify(username, password) {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("SOCKS5 auth failed".into());
        }
        stream.write_all(&[0x01, 0x00]).await?;
        Some(username.to_string())
    } else {
        if !methods.contains(&SOCKS5_NO_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, SOCKS5_NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support no-auth SOCKS5".into());
        }
        stream.write_all(&[SOCKS5_VERSION, SOCKS5_NO_AUTH]).await?;
        None
    };

    let mut req = [0u8; 4];
    read_exact_before(stream, &mut req, deadline).await?;
    if req[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version in request".into());
    }
    let cmd = req[1];
    let atyp = req[3];
    let (host, dst_ip, dst_port) = parse_socks5_address(stream, atyp, deadline).await?;

    if cmd == SOCKS5_CMD_UDP_ASSOCIATE {
        return Ok(Socks5PostHandshake::UdpAssociate {
            requested_ip: dst_ip,
            requested_port: dst_port,
            in_user,
        });
    }

    if cmd != SOCKS5_CMD_CONNECT {
        let reply = [SOCKS5_VERSION, 0x07, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0];
        stream.write_all(&reply).await?;
        return Err(format!("unsupported SOCKS5 command: {cmd}").into());
    }

    if dst_ip.is_none() && !is_valid_host(&host) {
        let reply = [
            SOCKS5_VERSION,
            SOCKS5_REP_GENERAL_FAILURE,
            0x00,
            SOCKS5_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        stream.write_all(&reply).await?;
        return Err("SOCKS5 CONNECT to non-hostname".into());
    }

    let reply = [
        SOCKS5_VERSION,
        SOCKS5_REP_SUCCESS,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    stream.write_all(&reply).await?;

    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Socks5,
        src_ip: Some(src_addr.ip()),
        src_port: src_addr.port(),
        dst_ip,
        dst_port,
        host: Metadata::lower_host(&host),
        in_name: in_name.into(),
        in_port,
        in_user: in_user.as_deref().map(Into::into),
        ..Default::default()
    };

    if let Some(rt) = sniffer {
        rt.sniff(stream, &mut metadata).await;
    }

    Ok(Socks5PostHandshake::Connect(metadata))
}

/// Relay a SOCKS5 CONNECT stream, noting what the client speaks as its bytes pass.
async fn route_observed_tcp(tunnel: &Tunnel, stream: TcpStream, metadata: Metadata) {
    // The tunnel keeps appending to notes its inbound opened.
    ConnNotes::scope(tunnel.inner().connection_notes(), async {
        let mut stream = ObservedStream::new(stream, &[]);
        // Boxed: proving the nested relay future `Send` exceeds the recursion limit.
        let relay: Pin<Box<dyn Future<Output = ()> + Send + '_>> = Box::pin(route_inbound_tcp(
            tunnel.inner(),
            &mut stream,
            metadata,
            &[],
        ));
        relay.await;
        if !stream.settled() {
            // A failed dial leaves the client's first bytes unread in the socket.
            let mut first = [0u8; 2048];
            let peek = stream.get_ref().peek(&mut first);
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::ZERO, peek).await {
                stream.observe(&first[..n]);
            }
        }
    })
    .await;
}

async fn parse_socks5_address(
    stream: &mut TcpStream,
    atyp: u8,
    deadline: tokio::time::Instant,
) -> Result<(String, Option<IpAddr>, u16), Box<dyn std::error::Error + Send + Sync>> {
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            read_exact_before(stream, &mut addr, deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]));
            let port = u16::from_be_bytes(port_buf);
            Ok((String::new(), Some(ip), port))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact_before(stream, &mut len, deadline).await?;
            let dlen = len[0] as usize;
            let mut domain_buf = [0u8; 255];
            read_exact_before(stream, &mut domain_buf[..dlen], deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let host = std::str::from_utf8(&domain_buf[..dlen])
                .map_err(|_| "invalid domain name encoding")?
                .to_string();
            let port = u16::from_be_bytes(port_buf);
            Ok((host, None, port))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            read_exact_before(stream, &mut addr, deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let ip = IpAddr::V6(Ipv6Addr::from(addr));
            let port = u16::from_be_bytes(port_buf);
            Ok((String::new(), Some(ip), port))
        }
        _ => Err(format!("unsupported address type: {atyp}").into()),
    }
}

async fn read_exact_before(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout_at(deadline, stream.read_exact(buf))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum UdpSessionKey {
    Addr(SocketAddr),
    Host(String, u16),
}

struct TrackedUdpSession {
    tx: mpsc::Sender<Vec<u8>>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
    task: tokio::task::AbortHandle,
}

impl Drop for TrackedUdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum UdpDeliver {
    Done,
    Miss,
}

fn udp_monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

async fn handle_udp_associate_tracked(
    tunnel: &Tunnel,
    mut control: TcpStream,
    src_addr: SocketAddr,
    requested_ip: Option<IpAddr>,
    requested_port: u16,
    inbound: &Metadata,
) -> io::Result<()> {
    let local_ip = control.local_addr()?.ip();
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    let bnd = relay.local_addr()?;

    write_associate_reply(&mut control, bnd).await?;
    debug!("SOCKS5 UDP ASSOCIATE from {src_addr}: relay bound on {bnd}");

    let tunnel_id = Arc::as_ptr(tunnel.statistics()) as usize;
    let inner = Arc::clone(tunnel.inner());
    let mut nat: HashMap<UdpSessionKey, TrackedUdpSession> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 16];
    let requested_ip = requested_ip.filter(|ip| !ip.is_unspecified());
    let mut client_endpoint = match (requested_ip, requested_port) {
        (Some(ip), port) if ip == src_addr.ip() && port != 0 => Some(SocketAddr::new(ip, port)),
        (None, port) if port != 0 => Some(SocketAddr::new(src_addr.ip(), port)),
        _ => None,
    };
    let mut sweeper = tokio::time::interval(SOCKS5_UDP_NAT_SWEEP_INTERVAL);
    sweeper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut recv_backoff = ErrorBackoff::new();

    loop {
        tokio::select! {
            r = control.read(&mut ctrl_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            r = relay.recv_from(&mut buf) => {
                let (n, client) = match r {
                    Ok(v) => {
                        recv_backoff.succeeded();
                        v
                    }
                    Err(e) => {
                        if recv_backoff.failed(&e).await {
                            warn!("SOCKS5 UDP recv error: {e}");
                        } else {
                            debug!("SOCKS5 UDP recv error: {e}");
                        }
                        continue;
                    }
                };
                if client.ip() != src_addr.ip() {
                    continue;
                }
                match client_endpoint {
                    Some(expected) if client != expected => {
                        continue;
                    }
                    None => {
                        if parse_udp_request(&buf[..n]).is_err() {
                            continue;
                        }
                        client_endpoint = Some(client);
                    }
                    Some(_) => {}
                }
                if let Err(e) = handle_udp_client_datagram(
                    tunnel_id,
                    &inner,
                    &relay,
                    &mut nat,
                    &buf[..n],
                    client,
                    inbound,
                ) {
                    debug!("SOCKS5 UDP datagram from {client}: {e}");
                }
            }
            _ = sweeper.tick() => {
                let idle_ms = meow_tunnel::udp::DEFAULT_UDP_IDLE.as_millis() as u64;
                let now = udp_monotonic_ms() as meow_common::atomic::Uint;
                nat.retain(|_, session| {
                    if session.dead.load(Ordering::Relaxed) {
                        return false;
                    }
                    let last = session.last_activity_ms.load(Ordering::Relaxed);
                    #[allow(clippy::useless_conversion)]
                    let elapsed = u64::from(now.wrapping_sub(last));
                    elapsed < idle_ms
                });
            }
        }
    }

    Ok(())
}

fn handle_udp_client_datagram(
    tunnel_id: usize,
    inner: &Arc<TunnelInner>,
    relay: &Arc<UdpSocket>,
    nat: &mut HashMap<UdpSessionKey, TrackedUdpSession>,
    packet: &[u8],
    client: SocketAddr,
    inbound: &Metadata,
) -> Result<(), String> {
    let (dst_ip, raw_host, dst_port, data_offset) = parse_udp_request(packet)?;
    let payload = &packet[data_offset..];
    let host_lower = Metadata::lower_host(&raw_host);

    let provisional = match dst_ip
        .or_else(|| metadata_ip_literal(&host_lower))
        .map(|ip| ip.to_canonical())
    {
        Some(ip) => UdpSessionKey::Addr(SocketAddr::new(ip, dst_port)),
        None => UdpSessionKey::Host(host_lower.to_string(), dst_port),
    };
    if matches!(
        deliver_udp_to_existing(nat, &provisional, payload),
        UdpDeliver::Done
    ) {
        return Ok(());
    }

    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Socks5,
        src_ip: Some(client.ip()),
        src_port: client.port(),
        dst_ip,
        dst_port,
        host: host_lower,
        in_name: inbound.in_name.clone(),
        in_port: inbound.in_port,
        in_user: inbound.in_user.clone(),
        ..Default::default()
    };

    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return Ok(());
    }

    let key = match metadata.dst_ip {
        Some(ip) => UdpSessionKey::Addr(SocketAddr::new(ip, dst_port)),
        None => UdpSessionKey::Host(metadata.host.to_string(), dst_port),
    };
    if key != provisional
        && matches!(deliver_udp_to_existing(nat, &key, payload), UdpDeliver::Done)
    {
        return Ok(());
    }

    start_udp_session(
        tunnel_id,
        inner,
        relay,
        nat,
        key,
        client,
        metadata,
        payload.to_vec(),
    )
}

fn deliver_udp_to_existing(
    nat: &mut HashMap<UdpSessionKey, TrackedUdpSession>,
    key: &UdpSessionKey,
    payload: &[u8],
) -> UdpDeliver {
    let Some(session) = nat.get(key) else {
        return UdpDeliver::Miss;
    };
    if session.dead.load(Ordering::Relaxed) {
        nat.remove(key);
        return UdpDeliver::Miss;
    }
    if session.tx.capacity() == 0 {
        return UdpDeliver::Done;
    }
    match session.tx.try_send(payload.to_vec()) {
        Ok(()) => {
            session.last_activity_ms.store(
                udp_monotonic_ms() as meow_common::atomic::Uint,
                Ordering::Relaxed,
            );
            UdpDeliver::Done
        }
        Err(mpsc::error::TrySendError::Full(_)) => UdpDeliver::Done,
        Err(mpsc::error::TrySendError::Closed(_)) => {
            nat.remove(key);
            UdpDeliver::Miss
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_udp_session(
    tunnel_id: usize,
    inner: &Arc<TunnelInner>,
    relay: &Arc<UdpSocket>,
    nat: &mut HashMap<UdpSessionKey, TrackedUdpSession>,
    key: UdpSessionKey,
    client: SocketAddr,
    metadata: Metadata,
    first: Vec<u8>,
) -> Result<(), String> {
    if nat.len() >= SOCKS5_UDP_MAX_SESSIONS {
        nat.retain(|_, s| !s.dead.load(Ordering::Relaxed));
        if nat.len() >= SOCKS5_UDP_MAX_SESSIONS {
            if let Some(oldest) = nat
                .iter()
                .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
            {
                nat.remove(&oldest);
            }
        }
    }

    let app_protocol = udp_app_protocol(&first);
    let (tx, rx) = mpsc::channel(SOCKS5_UDP_SESSION_QUEUE);
    tx.try_send(first)
        .map_err(|_| "fresh session queue rejected payload".to_string())?;

    let last_activity_ms = Arc::new(AtomicU::new(
        udp_monotonic_ms() as meow_common::atomic::Uint,
    ));
    let dead = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(run_tracked_udp_session(
        tunnel_id,
        Arc::clone(inner),
        Arc::clone(relay),
        metadata,
        client,
        rx,
        Arc::clone(&last_activity_ms),
        Arc::clone(&dead),
        app_protocol,
    ))
    .abort_handle();

    nat.insert(
        key,
        TrackedUdpSession {
            tx,
            last_activity_ms,
            dead,
            task,
        },
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_tracked_udp_session(
    tunnel_id: usize,
    inner: Arc<TunnelInner>,
    relay: Arc<UdpSocket>,
    mut metadata: Metadata,
    client: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
    app_protocol: Option<AppProtocol>,
) {
    struct DeadOnExit(Arc<AtomicBool>);
    impl Drop for DeadOnExit {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _dead_guard = DeadOnExit(Arc::clone(&dead));
    let mut flush = inner.udp_flush_watch();

    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }

    let started_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(1);

    inner.pre_resolve(&mut metadata).await;
    inner.resolve_udp_dst(&mut metadata).await;

    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = inner.resolve_proxy(&metadata).await
    else {
        return;
    };

    let (chains, leaf_type) = connection_chain_and_leaf_type(proxy.as_ref(), &metadata);
    let route = flow_detail::route(chains.iter().map(String::as_str));
    let rule = format_rule_label(&rule_name, &rule_payload);
    let (policy, outbound) = format_policy_and_outbound_strs(&chains, &rule);
    let domain = sanitize_domain(&metadata.host)
        .or_else(|| sanitize_domain(&metadata.sniff_host))
        .unwrap_or_default();
    let is_internal = metadata.is_internal();
    let is_blocked = is_blocked_adapter_type(leaf_type)
        || chains
            .first()
            .is_some_and(|leaf| is_blocked_outbound_name(leaf));
    let (id_u128, id_str) = new_uuid_v4();
    let detail = |notes: Option<&ConnNotes>| {
        flow_detail::udp_detail(
            proxy.as_ref(),
            &metadata,
            app_protocol,
            notes,
        )
    };

    if is_blocked {
        if !is_internal {
            let ended_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(started_at);
            udp_tracker().lock().record_immediate_ended(
                tunnel_id,
                UdpClosedFlow {
                    id_u128,
                    id_str,
                    started_at,
                    ended_at: ended_at.max(started_at).max(1),
                    domain,
                    route,
                    rule,
                    policy,
                    outbound,
                    uploaded: 0,
                    downloaded: 0,
                    status: FlowStatus::Blocked,
                    latency_ms: None,
                    detail: detail(None).blocked().into_option(),
                },
            );
        }
        return;
    }

    let Some(dst_ip) = metadata.dst_ip else {
        if !is_internal {
            let ended_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(started_at);
            udp_tracker().lock().record_immediate_ended(
                tunnel_id,
                UdpClosedFlow {
                    id_u128,
                    id_str,
                    started_at,
                    ended_at: ended_at.max(started_at).max(1),
                    domain,
                    route,
                    rule,
                    policy,
                    outbound,
                    uploaded: 0,
                    downloaded: 0,
                    status: FlowStatus::Failed,
                    latency_ms: None,
                    detail: detail(None)
                        .failed(Failure::new(Stage::Dns, Reason::DnsFailed))
                        .into_option(),
                },
            );
        }
        return;
    };
    let dst_addr = SocketAddr::new(dst_ip, metadata.dst_port);

    info!(
        "UDP {} --> {} match {} using {}",
        client,
        metadata.remote_address(),
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    let (dialed, notes) = watch_udp_dial(inner.dial_udp(proxy.as_ref(), &metadata)).await;
    let detail = detail(Some(&notes));
    let conn: Arc<dyn meow_common::ProxyPacketConn> =
        match dialed {
            Ok(c) => Arc::from(c),
            Err(e) => {
                debug!(
                    "SOCKS5 UDP session to {}: dial_udp via {}: {e}",
                    metadata.remote_address(),
                    proxy.name()
                );
                if !is_internal {
                    let ended_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(started_at);
                    udp_tracker().lock().record_immediate_ended(
                        tunnel_id,
                        UdpClosedFlow {
                            id_u128,
                            id_str,
                            started_at,
                            ended_at: ended_at.max(started_at).max(1),
                            domain,
                            route,
                            rule,
                            policy,
                            outbound,
                            uploaded: 0,
                            downloaded: 0,
                            status: classify_meow_error(&e),
                            latency_ms: None,
                            detail: detail.failed(udp_dial_failure(&e, &notes)).into_option(),
                        },
                    );
                }
                return;
            }
        };

    if flush.is_flushed() {
        let _ = conn.close();
        if !is_internal {
            let ended_at = u64::try_from(now_unix_ms().max(1)).unwrap_or(started_at);
            udp_tracker().lock().record_immediate_ended(
                tunnel_id,
                UdpClosedFlow {
                    id_u128,
                    id_str,
                    started_at,
                    ended_at: ended_at.max(started_at).max(1),
                    domain,
                    route,
                    rule,
                    policy,
                    outbound,
                    uploaded: 0,
                    downloaded: 0,
                    status: FlowStatus::Closed,
                    latency_ms: None,
                    // Nothing was sent: only the route is known.
                    detail: detail.into_option(),
                },
            );
        }
        return;
    }

    let flow_guard = if !is_internal {
        Some(UdpFlowGuard::start(Arc::new(UdpActiveFlow {
            id_u128,
            id_str,
            tunnel_id,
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
        })))
    } else {
        None
    };

    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let reply_flow = flow_guard.as_ref().map(UdpFlowGuard::handle);
    let mut reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        let last_activity_ms = Arc::clone(&last_activity_ms);
        async move {
            let mut rbuf = vec![0u8; 65535];
            loop {
                match conn.read_packet(&mut rbuf).await {
                    Ok((m, src)) => {
                        if let Some(flow) = &reply_flow {
                            flow.add_download(m as u64);
                        }
                        let mut out = Vec::with_capacity(m + 24);
                        encode_udp_header(&mut out, &src);
                        out.extend_from_slice(&rbuf[..m]);
                        if relay.send_to(&out, client).await.is_err() {
                            break;
                        }
                        last_activity_ms.store(
                            udp_monotonic_ms() as meow_common::atomic::Uint,
                            Ordering::Relaxed,
                        );
                    }
                    Err(e) => {
                        if let Some(flow) = &reply_flow {
                            flow.fail(&e, false);
                        }
                        break;
                    }
                }
            }
        }
    });
    let _reply_guard = AbortOnDrop(reply_task.abort_handle());

    loop {
        tokio::select! {
            queued = rx.recv() => match queued {
                Some(payload) => {
                    match conn.write_packet(&payload, &dst_addr).await {
                        Ok(written) => {
                            if let Some(guard) = &flow_guard {
                                guard.add_upload(written as u64);
                            }
                            last_activity_ms.store(
                                udp_monotonic_ms() as meow_common::atomic::Uint,
                                Ordering::Relaxed,
                            );
                        }
                        Err(e) => {
                            debug!("SOCKS5 UDP session to {dst_addr}: upstream write: {e}");
                            if let Some(guard) = &flow_guard {
                                guard.flow.fail(&e, true);
                            }
                            return;
                        }
                    }
                }
                None => return,
            },
            done = &mut reply_task => {
                let reason = match done {
                    Ok(()) => "reply reader exited".to_string(),
                    Err(e) => format!("reply reader task: {e}"),
                };
                debug!("SOCKS5 UDP session to {dst_addr}: {reason}; next datagram re-dials");
                return;
            }
            () = flush.flushed() => {
                debug!("SOCKS5 UDP session to {dst_addr}: outbound sessions flushed; next datagram re-dials");
                if let Some(guard) = &flow_guard {
                    guard.flow.detail.interrupt();
                }
                let _ = conn.close();
                return;
            }
        }
    }
}

async fn write_associate_reply(control: &mut TcpStream, bnd: SocketAddr) -> io::Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[SOCKS5_VERSION, SOCKS5_REP_SUCCESS, 0x00]);
    match bnd.ip() {
        IpAddr::V4(v4) => {
            reply.push(SOCKS5_ATYP_IPV4);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(SOCKS5_ATYP_IPV6);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bnd.port().to_be_bytes());
    control.write_all(&reply).await
}

fn parse_udp_request(buf: &[u8]) -> Result<(Option<IpAddr>, String, u16, usize), String> {
    if buf.len() < 4 {
        return Err("short UDP request".into());
    }
    if buf[2] != 0 {
        return Err("fragmented UDP datagram not supported".into());
    }
    let atyp = buf[3];
    let mut pos = 4;
    let (dst_ip, host) = match atyp {
        SOCKS5_ATYP_IPV4 => {
            if buf.len() < pos + 4 + 2 {
                return Err("truncated v4 UDP request".into());
            }
            let ip = IpAddr::from([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            (Some(ip), String::new())
        }
        SOCKS5_ATYP_IPV6 => {
            if buf.len() < pos + 16 + 2 {
                return Err("truncated v6 UDP request".into());
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            (Some(IpAddr::from(o)), String::new())
        }
        SOCKS5_ATYP_DOMAIN => {
            let dlen = *buf.get(4).ok_or("missing domain length")? as usize;
            pos = 5;
            if buf.len() < pos + dlen + 2 {
                return Err("truncated domain UDP request".into());
            }
            let host = std::str::from_utf8(&buf[pos..pos + dlen])
                .map_err(|_| "non-utf8 domain".to_string())?;
            if !is_valid_host(host) {
                return Err("domain is not a hostname".into());
            }
            let host = host.to_string();
            pos += dlen;
            (None, host)
        }
        other => return Err(format!("unknown atyp {other:#04x}")),
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Ok((dst_ip, host, port, pos))
}

fn encode_udp_header(out: &mut Vec<u8>, addr: &SocketAddr) {
    out.extend_from_slice(&[0, 0, 0]);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(SOCKS5_ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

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

fn new_uuid_v4() -> (u128, String) {
    let mut bytes = rand::random::<[u8; 16]>();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id_u128 = u128::from_be_bytes(bytes);
    let id_str = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
        u16::from_be_bytes([bytes[8], bytes[9]]),
        u64::from_be_bytes([
            0, 0, bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        ]),
    );
    (id_u128, id_str)
}

fn parse_uuid_u128(s: &str) -> Option<u128> {
    let mut acc = 0u128;
    let mut nibbles = 0usize;
    for b in s.bytes() {
        if b == b'-' {
            continue;
        }
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u128,
            b'a'..=b'f' => (b - b'a' + 10) as u128,
            b'A'..=b'F' => (b - b'A' + 10) as u128,
            _ => return None,
        };
        acc = (acc << 4) | digit;
        nibbles += 1;
    }
    (nibbles == 32).then_some(acc)
}

// ---------------------------------------------------------------------------
// Truthful Outcome & Latency Classification (No Invented Data)
// ---------------------------------------------------------------------------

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

fn classify_meow_error(err: &MeowError) -> FlowStatus {
    if let MeowError::Io(io_err) = err {
        if io_err.kind() == io::ErrorKind::TimedOut {
            return FlowStatus::Timeout;
        }
    }
    if is_timeout_text(&err.to_string()) {
        FlowStatus::Timeout
    } else {
        FlowStatus::Failed
    }
}

/// Derive `(status, latency_ms)` truthfully from upstream `chains` and
/// `ConnNotes`. Never exposes note/error text and never invents latency.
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

    // Real TCP dial latency comes exclusively from meow-tunnel's
    // `Dial: "Connected in {ms} ms"` note (never from duration or failed dials).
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
            let err_part = rest
                .split_once(": ")
                .map(|(_, err)| err)
                .unwrap_or(rest);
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

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn floor_to_second(ms: i64) -> i64 {
    ms.saturating_sub(ms.rem_euclid(1000))
}

/// Sanitize a destination domain to a bare lowercase ASCII hostname.
/// Rejects raw IPv4/IPv6/numeric literals, schemes, ports, paths, queries,
/// fragments, userinfo, and control characters.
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
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }

    let mut has_alpha = false;
    let mut all_numeric_or_hex_labels = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        let is_hex_label = label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let is_digits_label = label.bytes().all(|b| b.is_ascii_digit());
        if !is_hex_label && !is_digits_label {
            all_numeric_or_hex_labels = false;
        }
        for b in label.bytes() {
            if b.is_ascii_lowercase() {
                has_alpha = true;
            } else if !b.is_ascii_digit() && b != b'-' {
                return None;
            }
        }
    }

    if !has_alpha || all_numeric_or_hex_labels {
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

/// Sanitize a proxy, group, or rule-set label.
/// Strips control characters, rejects URLs, credentials, IP/SocketAddr/CIDR
/// literals, and bounds length.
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
    let capped: String = trimmed.chars().take(MAX_ROUTE_LABEL_CHARS).collect();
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

/// Derive a privacy-safe, human-readable rule label for flow & diagnostic data.
/// Uses sanitized `rule_payload` ONLY for `RULE-SET`; maps `MATCH`/`Final` to
/// `"默认"` and other rule types to readable labels so raw IPs, ports, process
/// names, or regex/YAML patterns are never exposed.
fn format_rule_label(rule_type: &str, rule_payload: &str) -> String {
    let trimmed = rule_type.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "RULE-SET" | "RULESET" => sanitize_label(rule_payload).unwrap_or_else(|| "规则组".to_string()),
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

/// Extract `(policy, outbound)` from meow's `chains` slice (`[leaf, ..., outer_group]`).
/// `outbound` is `chains[0]` (with `DIRECT` -> `"直连"`, `REJECT*` -> `"拦截"`).
/// `policy` is the outer target group (`chains[last]`) when `chains.len() >= 2`,
/// otherwise falls back to `rule`.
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
    // Prefer bare hostname from metadata.host or sniff_host; leave empty (never IP) for raw-IP flows.
    let domain = sanitize_domain(&info.metadata.host)
        .or_else(|| sanitize_domain(&info.metadata.sniff_host))
        .unwrap_or_default();
    let rule = format_rule_label(&info.rule, &info.rule_payload);
    let (policy, outbound) = format_policy_and_outbound(&info.chains, &rule);
    let uploaded = u64::try_from(info.counters.upload_bytes().max(0)).unwrap_or(0);
    let downloaded = u64::try_from(info.counters.download_bytes().max(0)).unwrap_or(0);
    let network = FlowNetwork::from(info.metadata.network);
    let (status, latency_ms) =
        classify_connection_outcome(network, &info.chains, notes, closed);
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

/// Zero-dependency RFC 3339 timestamp parser returning Unix milliseconds.
/// Handles `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`.
fn parse_rfc3339_to_unix_ms(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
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

    if !(1..=12).contains(&month) || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return None;
    }
    if !(0..=60).contains(&second_raw) {
        return None;
    }
    let second = second_raw.min(59);
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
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
            if sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn parse_digits(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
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

/// Howard Hinnant's civil-to-days algorithm: returns days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Enable (`enabled != 0`) or disable (`enabled == 0`) opt-in completed
/// connection diagnostics sampling on the active engine tunnel.
///
/// Default is OFF. Enabling establishes an enable-time boundary and snapshots
/// pre-existing TCP and UDP connection IDs so older connections are never
/// exported. Disabling stops diagnostic export and resets diagnostics collector
/// state without disrupting local flow statistics.
#[no_mangle]
pub extern "C" fn dingo_enable_diagnostics(enabled: c_int) {
    let _ = std::panic::catch_unwind(|| {
        let tunnel = crate::engine::tunnel();
        let mut guard = collector().lock();
        guard.set_enabled(enabled != 0, tunnel.as_ref(), now_unix_ms());
    });
}

/// Return up to 32 newly ended TCP/UDP connection diagnostic samples as a UTF-8
/// JSON object `{"connections":[...]}`. Returns `{"connections":[]}` when
/// diagnostics are disabled or no new eligible samples are available.
///
/// Never returns NULL. Caller MUST free the returned string with
/// `meow_string_free`.
#[no_mangle]
pub extern "C" fn dingo_recent_diagnostics() -> *mut c_char {
    let json = std::panic::catch_unwind(|| {
        let tunnel = crate::engine::tunnel();
        let connections = {
            let mut guard = collector().lock();
            guard.collect_recent(tunnel.as_ref())
        };
        if connections.is_empty() {
            return EMPTY_PAYLOAD.to_string();
        }
        serde_json::to_string(&DiagnosticsPayload { connections })
            .unwrap_or_else(|_| EMPTY_PAYLOAD.to_string())
    })
    .unwrap_or_else(|_| EMPTY_PAYLOAD.to_string());

    CString::new(json)
        .unwrap_or_else(|_| CString::new(EMPTY_PAYLOAD).expect("static empty JSON has no NUL"))
        .into_raw()
}

/// Return bounded local flow statistics (TCP + UDP) as a UTF-8 JSON object:
/// `{"activeTcp":N,"flows":[...],"partial":bool}`.
///
/// Operates independently of reporting and diagnostics opt-in. Includes live
/// (`endedAt == 0`) and incrementally drained recently-closed (`endedAt > 0`)
/// TCP and UDP flows keyed by stable UUID with cumulative per-connection
/// counters, capped at 128 rows and 192 KiB per call. `activeTcp` reports the
/// exact live user TCP connection count. Signals `partial: true` on upstream or
/// UDP ring wrap, active cap hit, buffer overflow, or active-flow sampling.
///
/// Never returns NULL. Caller MUST free the returned string with
/// `meow_string_free`.
#[no_mangle]
pub extern "C" fn dingo_recent_flows() -> *mut c_char {
    let json = std::panic::catch_unwind(|| {
        let tunnel = crate::engine::tunnel();
        let payload = {
            let mut guard = flow_collector().lock();
            guard.collect_snapshot(tunnel.as_ref())
        };
        if payload.active_tcp == 0 && payload.flows.is_empty() && !payload.partial {
            return EMPTY_FLOWS_PAYLOAD.to_string();
        }
        serde_json::to_string(&payload).unwrap_or_else(|_| EMPTY_FLOWS_PAYLOAD.to_string())
    })
    .unwrap_or_else(|_| EMPTY_FLOWS_PAYLOAD.to_string());

    CString::new(json)
        .unwrap_or_else(|_| {
            CString::new(EMPTY_FLOWS_PAYLOAD).expect("static empty flows JSON has no NUL")
        })
        .into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::conn_notes::{ConnNotes, NoteKind};
    use meow_common::Metadata;
    use meow_tunnel::{ConnectionGuard, Statistics};

    fn make_tunnel() -> Tunnel {
        Tunnel::new(Arc::new(meow_dns::Resolver::new(
            Vec::new(),
            Vec::new(),
            meow_common::DnsMode::Normal,
            Arc::default(),
            false,
            false,
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn make_closed_detail_with_rule(
        stats: &Statistics,
        network: Network,
        host: &str,
        sniff_host: &str,
        internal: bool,
        start: &str,
        end: &str,
        rule: &str,
        rule_payload: &str,
        chains: &[&str],
        upload: i64,
        download: i64,
    ) -> ConnectionDetail {
        let meta = Metadata {
            network,
            host: host.into(),
            sniff_host: sniff_host.into(),
            internal,
            dst_ip: Some("203.0.113.42".parse().unwrap()),
            src_ip: Some("198.51.100.7".parse().unwrap()),
            dst_port: if network == Network::Udp { 443 } else { 443 },
            process: "SecretApp".into(),
            process_path: "/Applications/Secret.app".into(),
            ..Metadata::default()
        };
        let id = stats.track_connection(
            meta,
            rule.into(),
            rule_payload.into(),
            chains.iter().map(|s| Arc::<str>::from(*s)).collect(),
        );
        if let Some(counters) = stats.connection_counters(id) {
            stats.record_upload(&counters, upload);
            stats.record_download(&counters, download);
        }
        let mut detail = stats
            .connection_detail(id)
            .expect("tracked connection detail exists");
        stats.close_connection(id);
        detail.info.start = start.into();
        detail.closed = true;
        detail.end = Some(end.into());
        detail
    }

    #[allow(clippy::too_many_arguments)]
    fn make_closed_detail(
        stats: &Statistics,
        network: Network,
        host: &str,
        sniff_host: &str,
        internal: bool,
        start: &str,
        end: &str,
        chains: &[&str],
        upload: i64,
        download: i64,
    ) -> ConnectionDetail {
        make_closed_detail_with_rule(
            stats,
            network,
            host,
            sniff_host,
            internal,
            start,
            end,
            "DOMAIN-SUFFIX",
            "secret-rule-payload",
            chains,
            upload,
            download,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_active_info(
        stats: &Statistics,
        network: Network,
        host: &str,
        sniff_host: &str,
        internal: bool,
        start: &str,
        rule: &str,
        rule_payload: &str,
        chains: &[&str],
        upload: i64,
        download: i64,
    ) -> ConnectionInfo {
        let meta = Metadata {
            network,
            host: host.into(),
            sniff_host: sniff_host.into(),
            internal,
            dst_ip: Some("203.0.113.42".parse().unwrap()),
            src_ip: Some("198.51.100.7".parse().unwrap()),
            dst_port: 443,
            process: "SecretApp".into(),
            process_path: "/Applications/Secret.app".into(),
            ..Metadata::default()
        };
        let id = stats.track_connection(
            meta,
            rule.into(),
            rule_payload.into(),
            chains.iter().map(|s| Arc::<str>::from(*s)).collect(),
        );
        if let Some(counters) = stats.connection_counters(id) {
            stats.record_upload(&counters, upload);
            stats.record_download(&counters, download);
        }
        let mut detail = stats
            .connection_detail(id)
            .expect("tracked active detail exists");
        detail.info.start = start.into();
        detail.info
    }

    #[test]
    fn rfc3339_parser_handles_utc_fractions_offsets_and_leap_years() {
        assert_eq!(parse_rfc3339_to_unix_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-14T22:13:20Z"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-14T22:13:20.456Z"),
            Some(1_700_000_000_456)
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-15T06:13:20+08:00"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2024-02-29T12:00:00Z"),
            Some(1_709_208_000_000)
        );
        // 2023 is not a leap year
        assert_eq!(parse_rfc3339_to_unix_ms("2023-02-29T12:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_unix_ms("not-a-timestamp"), None);
    }

    #[test]
    fn domain_sanitizer_accepts_hostnames_and_rejects_ips_and_urls() {
        assert_eq!(
            sanitize_domain("Example.COM."),
            Some("example.com".to_string())
        );
        assert_eq!(
            sanitize_domain("sub-1.a.b.co.uk"),
            Some("sub-1.a.b.co.uk".to_string())
        );
        assert_eq!(
            sanitize_domain("xn--bcher-kva.example"),
            Some("xn--bcher-kva.example".to_string())
        );

        for bad in [
            "",
            ".",
            "1.2.3.4",
            "::1",
            "[::1]",
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "user@example.com",
            "bad\nexample.com",
            "-leading.example.com",
            "trailing-.example.com",
        ] {
            assert_eq!(sanitize_domain(bad), None, "expected reject for {bad:?}");
        }
    }

    #[test]
    fn a_route_is_whole_or_absent() {
        let long = "长".repeat(128);
        assert_eq!(
            flow_detail::route(["  HK-01  ", long.as_str(), "香港-01"]),
            ["HK-01", long.as_str(), "香港-01"]
        );
        assert_eq!(flow_detail::route(["a"; MAX_ROUTE_HOPS]).len(), MAX_ROUTE_HOPS);
        assert!(flow_detail::route(["a"; MAX_ROUTE_HOPS + 1]).is_empty());
        let overlong = "长".repeat(129);
        for bad in [
            "PROXY\r\n",
            "203.0.113.5",
            "203.0.113.5:443",
            "[::1]",
            "10.0.0.0/8",
            "https://secret.example",
            "user:pass@node",
            "",
            overlong.as_str(),
        ] {
            assert!(flow_detail::route(["leaf", bad, "Outer"]).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn rule_policy_and_outbound_mapping_preserves_privacy_and_contract() {
        assert_eq!(format_rule_label("RULE-SET", "AI 服务"), "AI 服务");
        assert_eq!(format_rule_label("RULE-SET", "10.0.0.0/8"), "规则组");
        assert_eq!(format_rule_label("MATCH", ""), "默认");
        assert_eq!(format_rule_label("Final", ""), "默认");
        assert_eq!(format_rule_label("DOMAIN-SUFFIX", "secret.internal"), "域名后缀");
        assert_eq!(format_rule_label("IP-CIDR", "192.0.2.0/24"), "IPv4 规则");
        assert_eq!(format_rule_label("PROCESS-NAME", "SecretApp"), "应用规则");

        let c_group: Vec<Arc<str>> = vec![Arc::from("hk-01"), Arc::from("Auto"), Arc::from("AI 节点")];
        assert_eq!(
            format_policy_and_outbound(&c_group, "AI 服务"),
            ("AI 节点".to_string(), "hk-01".to_string())
        );

        let c_direct: Vec<Arc<str>> = vec![Arc::from("DIRECT")];
        assert_eq!(
            format_policy_and_outbound(&c_direct, "默认"),
            ("默认".to_string(), "直连".to_string())
        );

        let c_reject: Vec<Arc<str>> = vec![Arc::from("REJECT")];
        assert_eq!(
            format_policy_and_outbound(&c_reject, "广告"),
            ("广告".to_string(), "拦截".to_string())
        );

        let c_direct_via_group: Vec<Arc<str>> = vec![Arc::from("DIRECT"), Arc::from("国内组")];
        assert_eq!(
            format_policy_and_outbound(&c_direct_via_group, "国家地区"),
            ("国内组".to_string(), "直连".to_string())
        );

        // IP-named leaf never leaks raw IP and never shifts outer group into outbound.
        let c_ip_leaf: Vec<Arc<str>> = vec![Arc::from("203.0.113.9"), Arc::from("PROXY")];
        assert_eq!(
            format_policy_and_outbound(&c_ip_leaf, "默认"),
            ("PROXY".to_string(), "未知出口".to_string())
        );
    }

    #[test]
    fn outcome_classifier_distinguishes_active_closed_blocked_failed_timeout_and_latency() {
        let direct: Vec<Arc<str>> = vec![Arc::from("DIRECT")];
        let reject: Vec<Arc<str>> = vec![Arc::from("REJECT")];
        let reject_drop: Vec<Arc<str>> = vec![Arc::from("REJECT-DROP"), Arc::from("AdBlock")];
        let proxy_named_timeout: Vec<Arc<str>> = vec![Arc::from("timeout-node"), Arc::from("PROXY")];

        // 1. Active TCP still dialing -> active, latency null
        let n_dialing = ConnNotes::new();
        n_dialing.push(NoteKind::Dial, format_args!("Dialing example.com:443 via DIRECT (Direct)"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_dialing), false),
            (FlowStatus::Active, None)
        );

        // 2. Active TCP already connected -> active, real latency
        let n_live = ConnNotes::new();
        n_live.push(NoteKind::Dial, format_args!("Dialing example.com:443 via DIRECT (Direct)"));
        n_live.push(NoteKind::Dial, format_args!("Connected in 17 ms"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_live), false),
            (FlowStatus::Active, Some(17))
        );

        // 3. Clean closed TCP -> closed, real latency
        n_live.push(NoteKind::Relay, format_args!("Closed: 100 B up, 200 B down"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_live), true),
            (FlowStatus::Closed, Some(17))
        );

        // 4. REJECT -> blocked, latency ALWAYS null (never 0ms!)
        let n_reject = ConnNotes::new();
        n_reject.push(NoteKind::Dial, format_args!("Dialing ads.example.com:443 via REJECT (Reject)"));
        n_reject.push(NoteKind::Dial, format_args!("Connected in 0 ms"));
        n_reject.push(NoteKind::Relay, format_args!("Closed: 0 B up, 0 B down"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &reject, Some(&n_reject), true),
            (FlowStatus::Blocked, None)
        );

        // 5. REJECT-DROP hitting 5s dial deadline -> blocked (NOT timeout!), latency null
        let n_drop = ConnNotes::new();
        n_drop.push(NoteKind::Dial, format_args!("Dialing ads.example.com:443 via REJECT-DROP (RejectDrop)"));
        n_drop.push(NoteKind::Dial, format_args!("Failed after 5000 ms: I/O error: dial via REJECT-DROP exceeded the 5s deadline"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &reject_drop, Some(&n_drop), true),
            (FlowStatus::Blocked, None)
        );

        // 6. Dial refused (even when proxy name contains "timeout") -> failed, latency null
        let n_fail = ConnNotes::new();
        n_fail.push(NoteKind::Dial, format_args!("Failed after 3 ms: I/O error: dial via timeout-node: Connection refused (os error 61)"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &proxy_named_timeout, Some(&n_fail), true),
            (FlowStatus::Failed, None)
        );

        // 7. Real dial deadline timeout -> timeout, latency null
        let n_timeout = ConnNotes::new();
        n_timeout.push(NoteKind::Dial, format_args!("Failed after 5001 ms: I/O error: dial via hk-01 exceeded the 5s deadline"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &proxy_named_timeout, Some(&n_timeout), true),
            (FlowStatus::Timeout, None)
        );

        // 8. Connected TCP hitting relay idle timeout -> timeout, preserves real connect latency!
        let n_idle = ConnNotes::new();
        n_idle.push(NoteKind::Dial, format_args!("Connected in 42 ms"));
        n_idle.push(NoteKind::Relay, format_args!("Ended with an error: relay idle timeout"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_idle), true),
            (FlowStatus::Timeout, Some(42))
        );

        // 9. Connected TCP hitting relay reset -> failed, preserves real connect latency
        let n_relay_err = ConnNotes::new();
        n_relay_err.push(NoteKind::Dial, format_args!("Connected in 9 ms"));
        n_relay_err.push(NoteKind::Relay, format_args!("Ended with an error: Connection reset by peer"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_relay_err), true),
            (FlowStatus::Failed, Some(9))
        );

        // 10. Closed by API or reload -> closed, keeps real connect latency
        let n_api = ConnNotes::new();
        n_api.push(NoteKind::Dial, format_args!("Connected in 12 ms"));
        n_api.push(NoteKind::Connection, format_args!("Closed by the API or a config reload"));
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Tcp, &direct, Some(&n_api), true),
            (FlowStatus::Closed, Some(12))
        );

        // 11. UDP never invents latency even if notes present
        assert_eq!(
            classify_connection_outcome(FlowNetwork::Udp, &direct, Some(&n_live), true),
            (FlowStatus::Closed, None)
        );
    }

    #[test]
    fn collector_filters_boundary_sanitizes_tcp_and_udp_and_avoids_leaks() {
        let tunnel = make_tunnel();
        let stats = tunnel.statistics();
        let mut c = DiagnosticsCollector::default();

        let d_before = make_closed_detail(
            stats,
            Network::Tcp,
            "before.example.com",
            "",
            false,
            "2023-11-14T22:13:19Z",
            "2023-11-14T22:13:20Z",
            &["DIRECT"],
            10,
            20,
        );
        let d_udp = make_closed_detail(
            stats,
            Network::Udp,
            "udp.example.com",
            "",
            false,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:22Z",
            &["DIRECT"],
            10,
            20,
        );
        let d_internal = make_closed_detail(
            stats,
            Network::Tcp,
            "probe.example.com",
            "",
            true,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:22Z",
            &["DIRECT"],
            10,
            20,
        );
        let d_raw_ip = make_closed_detail(
            stats,
            Network::Tcp,
            "203.0.113.5",
            "",
            false,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:22Z",
            &["DIRECT"],
            10,
            20,
        );
        let d_sniff_fallback = make_closed_detail(
            stats,
            Network::Tcp,
            "203.0.113.5",
            "Sniffed.Example.NET.",
            false,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:23Z",
            &["HK-01", "203.0.113.99", "PROXY\n"],
            100,
            200,
        );
        let d_valid = make_closed_detail(
            stats,
            Network::Tcp,
            "API.Example.COM",
            "",
            false,
            "2023-11-14T22:13:24Z",
            "2023-11-14T22:13:25Z",
            &["DIRECT"],
            300,
            400,
        );

        let newest_first = vec![
            d_valid,
            d_sniff_fallback,
            d_raw_ip,
            d_internal,
            d_udp,
            d_before,
        ];

        // Default OFF -> never returns anything
        assert!(c.collect_from_details(&newest_first).is_empty());

        // Enable at 2023-11-14T22:13:20.500Z (boundary floors to 22:13:20Z)
        c.set_enabled(true, Some(&tunnel), 1_700_000_000_500);
        let batch = c.collect_from_details(&newest_first);
        assert_eq!(batch.len(), 3);

        // Oldest-first order preserved (udp @ 22s, sniffed @ 23s, api @ 25s)
        assert_eq!(batch[0].domain, "udp.example.com");
        assert_eq!(batch[0].network, FlowNetwork::Udp);
        assert_eq!(batch[0].status, FlowStatus::Closed);
        assert_eq!(batch[0].latency_ms, None);
        assert_eq!(batch[0].outbound, "直连");

        assert_eq!(batch[1].domain, "sniffed.example.net");
        assert_eq!(batch[1].uploaded, 100);
        assert_eq!(batch[1].downloaded, 200);
        // One unshowable hop drops the path, not the connection.
        assert!(batch[1].route.is_empty());
        assert_eq!(batch[1].rule, "域名后缀");
        assert_eq!(batch[1].policy, "PROXY");
        assert_eq!(batch[1].outbound, "HK-01");
        assert_eq!(batch[1].network, FlowNetwork::Tcp);
        assert_eq!(batch[1].status, FlowStatus::Closed);
        assert_eq!(batch[1].latency_ms, None);

        assert_eq!(batch[2].domain, "api.example.com");
        assert_eq!(batch[2].uploaded, 300);
        assert_eq!(batch[2].downloaded, 400);
        assert_eq!(batch[2].route, vec!["DIRECT"]);
        assert_eq!(batch[2].rule, "域名后缀");
        assert_eq!(batch[2].policy, "域名后缀");
        assert_eq!(batch[2].outbound, "直连");
        assert_eq!(batch[2].network, FlowNetwork::Tcp);
        assert_eq!(batch[2].status, FlowStatus::Closed);

        // Serialized payload leaks no IPs, notes, process names, or rule payloads
        let encoded = serde_json::to_string(&DiagnosticsPayload { connections: batch }).unwrap();
        for forbidden in [
            "203.0.113.42",
            "198.51.100.7",
            "203.0.113.99",
            "SecretApp",
            "secret-rule-payload",
            "notes",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "payload must not leak {forbidden:?}: {encoded}"
            );
        }

        // Second poll dedupes everything already seen
        assert!(c.collect_from_details(&newest_first).is_empty());

        // Reload (re-calling enable on same tunnel) does not re-export seen records
        c.set_enabled(true, Some(&tunnel), 1_700_000_010_000);
        assert!(c.collect_from_details(&newest_first).is_empty());
    }

    #[test]
    fn collector_caps_at_32_per_call_and_paginates_chronologically() {
        let tunnel = make_tunnel();
        let stats = tunnel.statistics();
        let mut c = DiagnosticsCollector::default();
        c.set_enabled(true, Some(&tunnel), 1_700_000_000_000);

        let mut newest_first = Vec::new();
        for i in (0..40).rev() {
            let start = format!("2023-11-14T22:13:{:02}Z", 20 + (i / 2));
            let end = format!("2023-11-14T22:13:{:02}Z", 20 + (i / 2));
            newest_first.push(make_closed_detail(
                stats,
                Network::Tcp,
                &format!("host-{i:02}.example.com"),
                "",
                false,
                &start,
                &end,
                &["DIRECT"],
                i as i64,
                i as i64 * 2,
            ));
        }

        let first = c.collect_from_details(&newest_first);
        assert_eq!(first.len(), 32);
        let second = c.collect_from_details(&newest_first);
        assert_eq!(second.len(), 8);
        assert!(c.collect_from_details(&newest_first).is_empty());

        let mut domains: Vec<String> = first
            .iter()
            .chain(second.iter())
            .map(|r| r.domain.clone())
            .collect();
        domains.sort();
        domains.dedup();
        assert_eq!(domains.len(), 40);
        // Chronological order: every emitted ended_at is non-decreasing.
        let all: Vec<&DiagnosticConnection> = first.iter().chain(second.iter()).collect();
        for w in all.windows(2) {
            assert!(w[0].ended_at <= w[1].ended_at);
        }
    }

    #[test]
    fn collector_end_to_end_with_live_tunnel_recently_closed_and_opt_out_reset() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tunnel = make_tunnel();
        let mut c = DiagnosticsCollector::default();
        let mut flows = FlowCollector::default();

        // Pre-existing noted connection before diagnostics is enabled (always on for local flows)
        tunnel.set_connection_notes(true);
        rt.block_on(async {
            let notes = tunnel.inner().connection_notes();
            assert!(notes.is_some());
            ConnNotes::scope(notes, async {
                let meta = Metadata {
                    network: Network::Tcp,
                    host: "preexisting.example.com".into(),
                    ..Metadata::default()
                };
                let guard = ConnectionGuard::track(
                    tunnel.statistics(),
                    meta,
                    "MATCH".into(),
                    "".into(),
                    vec![Arc::<str>::from("DIRECT")].into_iter().collect(),
                );
                meow_common::conn_note!(Dial, "Connected in 14 ms");
                tunnel.statistics().record_upload(guard.counters(), 111);
                tunnel.statistics().record_download(guard.counters(), 222);
                meow_common::conn_note!(Relay, "Closed: 111 B up, 222 B down");
                drop(guard);
            })
            .await;
        });
        assert_eq!(tunnel.statistics().recently_closed().len(), 1);

        // Local flow collector captures it even while diagnostics is OFF
        let flow_snap_off = flows.collect_snapshot(Some(&tunnel));
        assert_eq!(flow_snap_off.active_tcp, 0);
        assert!(!flow_snap_off.partial);
        assert_eq!(flow_snap_off.flows.len(), 1);
        assert_eq!(flow_snap_off.flows[0].domain, "preexisting.example.com");
        assert_eq!(flow_snap_off.flows[0].rule, "默认");
        assert_eq!(flow_snap_off.flows[0].policy, "默认");
        assert_eq!(flow_snap_off.flows[0].outbound, "直连");
        assert_eq!(flow_snap_off.flows[0].uploaded, 111);
        assert_eq!(flow_snap_off.flows[0].downloaded, 222);
        assert_eq!(flow_snap_off.flows[0].count, 1);
        assert_eq!(flow_snap_off.flows[0].network, FlowNetwork::Tcp);
        assert_eq!(flow_snap_off.flows[0].status, FlowStatus::Closed);
        assert_eq!(flow_snap_off.flows[0].latency_ms, Some(14));
        assert!(flow_snap_off.flows[0].ended_at > 0);

        // Diagnostics is still OFF -> empty
        assert!(c.collect_recent(Some(&tunnel)).is_empty());

        // Enable diagnostics: must snapshot pre-existing closed connection so it is NOT exported
        c.set_enabled(true, Some(&tunnel), now_unix_ms());
        assert!(c.collect_recent(Some(&tunnel)).is_empty());

        // Open and close a new TCP connection after enabling
        rt.block_on(async {
            let notes = tunnel.inner().connection_notes();
            assert!(notes.is_some());
            ConnNotes::scope(notes, async {
                let meta = Metadata {
                    network: Network::Tcp,
                    host: "PostEnable.Example.COM".into(),
                    ..Metadata::default()
                };
                let guard = ConnectionGuard::track(
                    tunnel.statistics(),
                    meta,
                    "RULE-SET".into(),
                    "AI 服务".into(),
                    vec![Arc::<str>::from("SG-01"), Arc::<str>::from("PROXY")]
                        .into_iter()
                        .collect(),
                );
                meow_common::conn_note!(Dial, "Connected in 27 ms");
                tunnel.statistics().record_upload(guard.counters(), 512);
                tunnel.statistics().record_download(guard.counters(), 2048);
                meow_common::conn_note!(Relay, "Closed: 512 B up, 2048 B down");
                drop(guard);
            })
            .await;
        });

        let collected = c.collect_recent(Some(&tunnel));
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].domain, "postenable.example.com");
        assert_eq!(collected[0].uploaded, 512);
        assert_eq!(collected[0].downloaded, 2048);
        assert_eq!(collected[0].route, vec!["SG-01", "PROXY"]);
        assert_eq!(collected[0].rule, "AI 服务");
        assert_eq!(collected[0].policy, "PROXY");
        assert_eq!(collected[0].outbound, "SG-01");
        assert_eq!(collected[0].network, FlowNetwork::Tcp);
        assert_eq!(collected[0].status, FlowStatus::Closed);
        assert_eq!(collected[0].latency_ms, Some(27));

        // Local flows also receives the new closed connection once (without re-emitting preexisting)
        let flow_snap_on = flows.collect_snapshot(Some(&tunnel));
        assert_eq!(flow_snap_on.flows.len(), 1);
        assert_eq!(flow_snap_on.flows[0].id, collected[0].id);
        assert_eq!(flow_snap_on.flows[0].domain, "postenable.example.com");
        assert_eq!(flow_snap_on.flows[0].rule, "AI 服务");
        assert_eq!(flow_snap_on.flows[0].policy, "PROXY");
        assert_eq!(flow_snap_on.flows[0].outbound, "SG-01");
        assert_eq!(flow_snap_on.flows[0].network, FlowNetwork::Tcp);
        assert_eq!(flow_snap_on.flows[0].status, FlowStatus::Closed);
        assert_eq!(flow_snap_on.flows[0].latency_ms, Some(27));

        // Opt-out disables diagnostic export & resets collector, while local flows keep working!
        c.set_enabled(false, Some(&tunnel), now_unix_ms());
        assert!(c.collect_recent(Some(&tunnel)).is_empty());

        // Connection closed while diagnostics is OFF is captured by local flows ONLY, never diagnostics
        rt.block_on(async {
            let notes = tunnel.inner().connection_notes();
            assert!(notes.is_some());
            ConnNotes::scope(notes, async {
                let meta = Metadata {
                    network: Network::Tcp,
                    host: "while-opt-out.example.com".into(),
                    ..Metadata::default()
                };
                let guard = ConnectionGuard::track(
                    tunnel.statistics(),
                    meta,
                    "MATCH".into(),
                    "".into(),
                    vec![Arc::<str>::from("DIRECT")].into_iter().collect(),
                );
                tunnel.statistics().record_upload(guard.counters(), 77);
                drop(guard);
            })
            .await;
        });

        assert!(c.collect_recent(Some(&tunnel)).is_empty());
        let flow_snap_after = flows.collect_snapshot(Some(&tunnel));
        assert_eq!(flow_snap_after.flows.len(), 1);
        assert_eq!(flow_snap_after.flows[0].domain, "while-opt-out.example.com");

        // Re-enable diagnostics does NOT backfill disabled-period connections in the 256-entry ring
        c.set_enabled(true, Some(&tunnel), now_unix_ms());
        assert!(c.collect_recent(Some(&tunnel)).is_empty());
    }

    #[test]
    fn flow_collector_deduplicates_active_to_closed_and_sanitizes_privacy() {
        let tunnel = make_tunnel();
        let stats = tunnel.statistics();
        let tid = Arc::as_ptr(stats) as usize;
        let mut fc = FlowCollector::default();

        let active_domain = make_active_info(
            stats,
            Network::Tcp,
            "API.OpenAI.COM.",
            "",
            false,
            "2023-11-14T22:13:20Z",
            "RULE-SET",
            "AI 服务",
            &["us-01", "AI 策略"],
            100,
            200,
        );
        let active_raw_ip = make_active_info(
            stats,
            Network::Tcp,
            "203.0.113.55",
            "",
            false,
            "2023-11-14T22:13:21Z",
            "IP-CIDR",
            "203.0.113.0/24",
            &["DIRECT"],
            50,
            60,
        );
        let active_udp = make_active_info(
            stats,
            Network::Udp,
            "udp.example.com",
            "",
            false,
            "2023-11-14T22:13:21Z",
            "MATCH",
            "",
            &["DIRECT"],
            10,
            10,
        );
        let active_internal = make_active_info(
            stats,
            Network::Tcp,
            "probe.example.com",
            "",
            true,
            "2023-11-14T22:13:21Z",
            "MATCH",
            "",
            &["DIRECT"],
            10,
            10,
        );

        let snap1 = fc.collect_from_parts(
            tid,
            &[
                active_domain.clone(),
                active_raw_ip.clone(),
                active_udp.clone(),
                active_internal,
            ],
            &[],
        );
        // meow's own UDP entry is left to `UdpFlowTracker`, which lists the flow under
        // the id its history row will have.
        assert_eq!(snap1.active_tcp, 2);
        assert!(!snap1.partial);
        assert_eq!(snap1.flows.len(), 2);
        assert!(snap1.flows.iter().all(|r| r.id != active_udp.id.to_string()));

        let raw_ip_row = snap1
            .flows
            .iter()
            .find(|r| r.id == active_raw_ip.id.to_string())
            .expect("raw ip tcp row");
        assert_eq!(raw_ip_row.ended_at, 0);
        assert_eq!(raw_ip_row.domain, ""); // raw IP never exposed
        assert_eq!(raw_ip_row.rule, "IPv4 规则");
        assert_eq!(raw_ip_row.policy, "IPv4 规则");
        assert_eq!(raw_ip_row.outbound, "直连");
        assert_eq!(raw_ip_row.network, FlowNetwork::Tcp);
        assert_eq!(raw_ip_row.status, FlowStatus::Active);

        let domain_row = snap1
            .flows
            .iter()
            .find(|r| r.id == active_domain.id.to_string())
            .expect("domain tcp row");
        assert_eq!(domain_row.ended_at, 0);
        assert_eq!(domain_row.domain, "api.openai.com");
        assert_eq!(domain_row.rule, "AI 服务");
        assert_eq!(domain_row.policy, "AI 策略");
        assert_eq!(domain_row.outbound, "us-01");
        assert_eq!(domain_row.route, ["us-01", "AI 策略"]);
        assert_eq!(domain_row.network, FlowNetwork::Tcp);
        assert_eq!(domain_row.status, FlowStatus::Active);

        // Privacy check on serialized JSON
        let encoded = serde_json::to_string(&snap1).unwrap();
        for forbidden in [
            "203.0.113.55",
            "203.0.113.42",
            "198.51.100.7",
            "203.0.113.0/24",
            "SecretApp",
            "notes",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "flow JSON leaked {forbidden:?}: {encoded}"
            );
        }

        // Now simulate race where `active_domain` appeared in active snapshot AND closed before recently_closed read
        stats.record_download(&active_domain.counters, 800); // cumulative now 1000
        let closed_domain = ConnectionDetail {
            info: active_domain.clone(),
            closed: true,
            end: Some("2023-11-14T22:13:25Z".into()),
            notes: stats
                .connection_detail(active_domain.id)
                .expect("detail")
                .notes,
        };
        let snap2 = fc.collect_from_parts(tid, &[active_domain, active_raw_ip], &[closed_domain]);
        // Only active_raw_ip remains active; active_domain appears ONCE as closed with cumulative 1000 download!
        assert_eq!(snap2.active_tcp, 1);
        assert_eq!(snap2.flows.len(), 2);
        let closed_rows: Vec<&FlowRow> = snap2.flows.iter().filter(|r| r.ended_at > 0).collect();
        let live_rows: Vec<&FlowRow> = snap2.flows.iter().filter(|r| r.ended_at == 0).collect();
        assert_eq!(closed_rows.len(), 1);
        assert_eq!(live_rows.len(), 1);
        assert_eq!(closed_rows[0].downloaded, 1000);
        assert_eq!(closed_rows[0].ended_at, 1_700_000_005_000);
        assert_eq!(closed_rows[0].status, FlowStatus::Closed);

        // Next poll with no new closes does NOT re-emit closed_domain
        let snap3 = fc.collect_from_parts(tid, &[], &[]);
        assert_eq!(snap3.active_tcp, 0);
        assert!(snap3.flows.is_empty());
        assert!(!snap3.partial);
    }

    /// Serialises the tests that use the process-wide trackers with those that start
    /// the engine: a start hands the UDP tracker to its own tunnel and a stop clears it.
    fn test_global_lock() -> parking_lot::MutexGuard<'static, ()> {
        crate::engine::LEDGER_TESTS.lock()
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// CONNECT through the mixed listener's handler, say `request`, and hang up once
    /// `reply` came back. Returns the flow's row.
    async fn socks_connect(tunnel: &Tunnel, port: u16, request: &[u8], reply: &[u8]) -> FlowRow {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (inbound, from) = listener.accept().await.unwrap();
        let handler = tokio::spawn(handle_mixed_connection(
            tunnel.clone(),
            inbound,
            from,
            None,
            "test".into(),
            0,
            None,
        ));
        app.write_all(&[5, 1, 0]).await.unwrap();
        app.read_exact(&mut [0u8; 2]).await.unwrap();
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&port.to_be_bytes());
        connect.extend_from_slice(request);
        app.write_all(&connect).await.unwrap();
        app.read_exact(&mut [0u8; 10]).await.unwrap();
        let mut got = vec![0u8; reply.len()];
        app.read_exact(&mut got).await.unwrap();
        assert_eq!(got, reply);
        if !reply.is_empty() {
            drop(app);
        }
        handler.await.unwrap();
        let closed = tunnel.statistics().recently_closed();
        flow_row_from_info(&closed[0].info, closed[0].notes.get(), 1).unwrap()
    }

    #[test]
    fn socks_flows_note_protocol_and_outcome_without_touching_the_stream() {
        test_runtime().block_on(async {
            let tunnel = make_tunnel();
            tunnel.set_connection_notes(true);
            tunnel.set_mode(meow_common::TunnelMode::Direct);
            let request: &[u8] = b"GET /secret HTTP/1.1\r\nHost: a.example.test\r\n\r\n";

            let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let echo = tokio::spawn(async move {
                let (mut peer, _) = server.accept().await.unwrap();
                let mut got = vec![0u8; request.len()];
                peer.read_exact(&mut got).await.unwrap();
                peer.write_all(&got).await.unwrap();
                let _ = peer.read(&mut [0u8; 1]).await;
            });
            let row = socks_connect(&tunnel, port, request, request).await;
            echo.await.unwrap();
            assert_eq!(row.status, FlowStatus::Closed);
            assert_eq!(
                serde_json::to_value(&row.detail).unwrap(),
                serde_json::json!({
                    "success": true, "stage": "relay", "port": port, "appProtocol": "http",
                    "proxyProtocol": "direct", "routeState": "confirmed", "node": "DIRECT",
                })
            );
            assert!(!serde_json::to_string(&row).unwrap().contains("secret"));

            // Nothing listens there any more, and the request was never relayed.
            let row = socks_connect(&tunnel, port, request, b"").await;
            let detail = row.detail.unwrap();
            assert_eq!(row.status, FlowStatus::Failed);
            assert_eq!(detail.success, Some(false));
            assert_eq!(detail.stage, Some(Stage::Dial));
            assert_eq!(detail.reason, Some(Reason::ConnectionRefused));
            assert_eq!(detail.app_protocol, Some(AppProtocol::Http));
        });
    }

    #[test]
    fn udp_tracker_lifecycle_respects_bounds_and_diagnostics_opt_in_boundary() {
        let _global = test_global_lock();
        let tunnel = make_tunnel();
        let tid = Arc::as_ptr(tunnel.statistics()) as usize;
        udp_tracker().lock().reset_for_tunnel(tid);

        let mut fc = FlowCollector::default();
        let mut dc = DiagnosticsCollector::default();

        // 1. Pre-existing blocked UDP before diagnostics enable -> visible in local flows, NEVER diagnostics
        let (pre_id_u128, pre_id_str) = new_uuid_v4();
        udp_tracker().lock().record_immediate_ended(
            tid,
            UdpClosedFlow {
                id_u128: pre_id_u128,
                id_str: pre_id_str.clone(),
                started_at: 1_700_000_000_100,
                ended_at: 1_700_000_000_105,
                domain: "pre-blocked.example.test".to_string(),
                route: vec!["REJECT".to_string()],
                rule: "完整域名".to_string(),
                policy: "完整域名".to_string(),
                outbound: "拦截".to_string(),
                uploaded: 0,
                downloaded: 0,
                status: FlowStatus::Blocked,
                latency_ms: None,
                detail: None,
            },
        );

        let snap0 = fc.collect_snapshot(Some(&tunnel));
        assert_eq!(snap0.active_tcp, 0);
        assert_eq!(snap0.flows.len(), 1);
        assert_eq!(snap0.flows[0].id, pre_id_str);
        assert_eq!(snap0.flows[0].network, FlowNetwork::Udp);
        assert_eq!(snap0.flows[0].status, FlowStatus::Blocked);
        assert_eq!(snap0.flows[0].latency_ms, None);

        // Enable diagnostics -> pre-existing UDP flow snapshotted & skipped!
        let now_ms = now_unix_ms();
        dc.set_enabled(true, Some(&tunnel), now_ms);
        assert!(dc.collect_recent(Some(&tunnel)).is_empty());

        // 2. Active UDP flow -> transitions to closed on drop, emitted in both flows & diagnostics
        let (live_id_u128, live_id_str) = new_uuid_v4();
        let started = u64::try_from(now_ms.max(1)).unwrap() + 1000;
        let guard = UdpFlowGuard::start(Arc::new(UdpActiveFlow {
            id_u128: live_id_u128,
            id_str: live_id_str.clone(),
            tunnel_id: tid,
            started_at: started,
            domain: "quic.example.test".to_string(),
            route: vec!["DIRECT".to_string()],
            rule: "默认".to_string(),
            policy: "默认".to_string(),
            outbound: "直连".to_string(),
            uploaded: AtomicU64::new(0),
            downloaded: AtomicU64::new(0),
            outcome: AtomicU8::new(UDP_OUTCOME_CLOSED),
            detail: UdpDetail::default(),
        }));
        guard.add_upload(1200);
        guard.handle().add_download(3400);

        // While active: appears in flows with status=active, NOT in diagnostics (ended only!)
        let snap_live = fc.collect_snapshot(Some(&tunnel));
        assert_eq!(snap_live.active_tcp, 0);
        assert_eq!(snap_live.flows.len(), 1);
        assert_eq!(snap_live.flows[0].id, live_id_str);
        assert_eq!(snap_live.flows[0].ended_at, 0);
        assert_eq!(snap_live.flows[0].network, FlowNetwork::Udp);
        assert_eq!(snap_live.flows[0].status, FlowStatus::Active);
        assert_eq!(snap_live.flows[0].uploaded, 1200);
        assert_eq!(snap_live.flows[0].downloaded, 3400);
        assert_eq!(snap_live.flows[0].latency_ms, None);
        assert!(dc.collect_recent(Some(&tunnel)).is_empty());

        // Drop guard -> ended!
        drop(guard);
        let snap_closed = fc.collect_snapshot(Some(&tunnel));
        assert_eq!(snap_closed.flows.len(), 1);
        assert_eq!(snap_closed.flows[0].id, live_id_str);
        assert!(snap_closed.flows[0].ended_at >= started);
        assert_eq!(snap_closed.flows[0].network, FlowNetwork::Udp);
        assert_eq!(snap_closed.flows[0].status, FlowStatus::Closed);
        assert_eq!(snap_closed.flows[0].latency_ms, None);

        let diag_udp = dc.collect_recent(Some(&tunnel));
        assert_eq!(diag_udp.len(), 1);
        assert_eq!(diag_udp[0].id, live_id_str);
        assert_eq!(diag_udp[0].domain, "quic.example.test");
        assert_eq!(diag_udp[0].network, FlowNetwork::Udp);
        assert_eq!(diag_udp[0].status, FlowStatus::Closed);
        assert_eq!(diag_udp[0].latency_ms, None);
        assert_eq!(diag_udp[0].uploaded, 1200);
        assert_eq!(diag_udp[0].downloaded, 3400);

        // Raw-IP UDP flow -> appears in local flows with domain="", NEVER exported in diagnostics
        let (raw_id_u128, raw_id_str) = new_uuid_v4();
        udp_tracker().lock().record_immediate_ended(
            tid,
            UdpClosedFlow {
                id_u128: raw_id_u128,
                id_str: raw_id_str.clone(),
                started_at: started + 10,
                ended_at: started + 20,
                domain: String::new(),
                route: vec!["DIRECT".to_string()],
                rule: "默认".to_string(),
                policy: "默认".to_string(),
                outbound: "直连".to_string(),
                uploaded: 50,
                downloaded: 0,
                status: FlowStatus::Failed,
                latency_ms: None,
                detail: None,
            },
        );
        let snap_raw = fc.collect_snapshot(Some(&tunnel));
        assert_eq!(snap_raw.flows.len(), 1);
        assert_eq!(snap_raw.flows[0].domain, "");
        assert_eq!(snap_raw.flows[0].status, FlowStatus::Failed);
        assert!(dc.collect_recent(Some(&tunnel)).is_empty());

        // 3. A real session: silence is no success, however the flow is recycled.
        test_runtime().block_on(async {
            tunnel.set_mode(meow_common::TunnelMode::Direct);
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let client = relay.local_addr().unwrap();
            let (tx, rx) = mpsc::channel(1);
            tx.send(b"ping".to_vec()).await.unwrap();
            let metadata = Metadata {
                network: Network::Udp,
                conn_type: ConnType::Socks5,
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                host: "silent.example.test".into(),
                ..Metadata::default()
            };
            let session = tokio::spawn(run_tracked_udp_session(
                tid,
                Arc::clone(tunnel.inner()),
                relay,
                metadata,
                client,
                rx,
                Arc::new(AtomicU::new(0)),
                Arc::new(AtomicBool::new(false)),
                Some(AppProtocol::Quic),
            ));
            server.recv_from(&mut [0u8; 8]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let live = fc.collect_snapshot(Some(&tunnel));
            assert_eq!(live.flows.len(), 1, "meow's own entry must not list it twice");
            assert_eq!(live.flows[0].route, ["DIRECT"]);
            drop(tx);
            session.await.unwrap();
            let ended = fc.collect_snapshot(Some(&tunnel));
            assert_eq!(ended.flows.len(), 1);
            assert_eq!(ended.flows[0].id, live.flows[0].id);
            assert_eq!(ended.flows[0].status, FlowStatus::Closed);
            assert_eq!(
                serde_json::to_value(&ended.flows[0].detail).unwrap(),
                serde_json::json!({
                    "stage": "relay", "reason": "noResponse", "port": port,
                    "appProtocol": "quic", "proxyProtocol": "direct",
                    "routeState": "confirmed", "node": "DIRECT",
                })
            );
        });

        // Engine stop clears UDP tracker completely
        on_engine_stop();
        assert_eq!(udp_tracker().lock().active_count_for_tunnel(tid), 0);
        assert!(udp_tracker().lock().recently_closed_for_tunnel(tid).is_empty());
    }

    #[test]
    fn flow_collector_paginates_burst_and_signals_partial_on_ring_wrap_and_active_sampling() {
        let tunnel = make_tunnel();
        let stats = tunnel.statistics();
        let tid = Arc::as_ptr(stats) as usize;
        let mut fc = FlowCollector::default();

        // 1. Burst of 150 closed flows (< 256 upstream ring): paginates losslessly across 2 polls without partial!
        let mut burst_newest_first = Vec::new();
        for i in (0..150).rev() {
            burst_newest_first.push(make_closed_detail_with_rule(
                stats,
                Network::Tcp,
                &format!("burst-{i}.example.com"),
                "",
                false,
                "2023-11-14T22:13:20Z",
                "2023-11-14T22:13:21Z",
                "MATCH",
                "",
                &["DIRECT"],
                i as i64 + 1,
                (i as i64 + 1) * 10,
            ));
        }

        let p1 = fc.collect_from_parts(tid, &[], &burst_newest_first);
        assert_eq!(p1.flows.len(), FLOW_MAX_ROWS_PER_CALL);
        assert!(!p1.partial);
        assert_eq!(p1.flows[0].domain, "burst-149.example.com");

        let p2 = fc.collect_from_parts(tid, &[], &burst_newest_first);
        assert_eq!(p2.flows.len(), 150 - FLOW_MAX_ROWS_PER_CALL);
        assert!(!p2.partial);
        assert_eq!(p2.flows.last().unwrap().domain, "burst-0.example.com");

        // All 150 unique IDs delivered, zero duplicates
        let mut all_ids = HashSet::new();
        for r in p1.flows.iter().chain(p2.flows.iter()) {
            assert!(all_ids.insert(r.id.clone()), "duplicate flow id {}", r.id);
        }
        assert_eq!(all_ids.len(), 150);

        // 2. Upstream 256-entry ring wrap (previous head UUID missing & len == 256) -> MUST signal partial!
        let mut wrapped_newest_first = Vec::new();
        for i in (0..RECENTLY_CLOSED_CAPACITY).rev() {
            wrapped_newest_first.push(make_closed_detail_with_rule(
                stats,
                Network::Tcp,
                &format!("wrap-{i}.example.com"),
                "",
                false,
                "2023-11-14T22:14:00Z",
                "2023-11-14T22:14:01Z",
                "MATCH",
                "",
                &["DIRECT"],
                1,
                2,
            ));
        }
        let wrap_poll = fc.collect_from_parts(tid, &[], &wrapped_newest_first);
        assert_eq!(wrap_poll.flows.len(), FLOW_MAX_ROWS_PER_CALL);
        assert!(wrap_poll.partial, "ring wrap must signal partial=true");
        // Drain remaining buffered rows from wrapped_newest_first
        let wrap_poll2 = fc.collect_from_parts(tid, &[], &wrapped_newest_first);
        assert_eq!(
            wrap_poll2.flows.len(),
            RECENTLY_CLOSED_CAPACITY - FLOW_MAX_ROWS_PER_CALL
        );

        // 3. Active sampling (> 128 active connections + pending closed) -> reports true activeTcp, reserves closed slots, signals partial!
        let mut many_active = Vec::new();
        for i in 0..160 {
            many_active.push(make_active_info(
                stats,
                Network::Tcp,
                &format!("live-{i}.example.com"),
                "",
                false,
                "2023-11-14T22:15:00Z",
                "MATCH",
                "",
                &["hk-01", "PROXY"],
                i as i64,
                i as i64 * 2,
            ));
        }
        let extra_closed = make_closed_detail_with_rule(
            stats,
            Network::Tcp,
            "closed-during-flood.example.com",
            "",
            false,
            "2023-11-14T22:15:00Z",
            "2023-11-14T22:15:01Z",
            "MATCH",
            "",
            &["DIRECT"],
            5,
            5,
        );
        let mut next_ring = vec![extra_closed];
        next_ring.extend(wrapped_newest_first.into_iter().take(10));

        let flood_poll = fc.collect_from_parts(tid, &many_active, &next_ring);
        assert_eq!(flood_poll.active_tcp, 160);
        assert_eq!(flood_poll.flows.len(), FLOW_MAX_ROWS_PER_CALL);
        assert!(flood_poll.partial, "sampled active set must signal partial=true");
        assert!(
            flood_poll
                .flows
                .iter()
                .any(|r| r.domain == "closed-during-flood.example.com" && r.ended_at > 0),
            "pending closed flow must not be starved during active flood"
        );
    }

    #[test]
    fn flow_collector_buffer_overflow_signals_partial_and_keeps_newest() {
        let tunnel = make_tunnel();
        let stats = tunnel.statistics();
        let tid = Arc::as_ptr(stats) as usize;
        let mut fc = FlowCollector::default();

        // Feed 2200 closed connections in batches of 100 (no upstream ring wrap!) so pending_closed > 2048
        let mut ring: VecDeque<ConnectionDetail> = VecDeque::new();
        for batch in 0..22 {
            for j in 0..100 {
                let idx = batch * 100 + j;
                let d = make_closed_detail_with_rule(
                    stats,
                    Network::Tcp,
                    &format!("seq-{idx}.example.com"),
                    "",
                    false,
                    "2023-11-14T22:20:00Z",
                    "2023-11-14T22:20:01Z",
                    "MATCH",
                    "",
                    &["DIRECT"],
                    1,
                    1,
                );
                ring.push_front(d);
                while ring.len() > RECENTLY_CLOSED_CAPACITY {
                    ring.pop_back();
                }
            }
            let slice: Vec<ConnectionDetail> = ring.iter().cloned().collect();
            fc.ingest_closed_details(tid, &slice);
        }

        let snap = fc.collect_from_parts(tid, &[], &[]);
        assert!(snap.partial, "pending_closed eviction must signal partial=true");
        assert_eq!(snap.flows.len(), FLOW_MAX_ROWS_PER_CALL);
        assert_eq!(snap.flows[0].domain, "seq-2199.example.com");
    }
}
