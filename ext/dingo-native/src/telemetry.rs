use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::config::sha256;
use crate::types::{FlowRow, Hour};

/// Milliseconds in one UTC hour.
pub const HOUR_MS: u64 = 3_600 * 1000;
/// Number of days of aggregate hourly history retained per scoped account.
pub const HOURS_RETENTION_DAYS: u64 = 35;
/// Retention window in milliseconds (35 days).
pub const HOURS_RETENTION_MS: u64 = HOURS_RETENTION_DAYS * 24 * HOUR_MS;
/// Hard cap on retained hourly buckets to guard against abnormal clock jumps.
pub const MAX_HOURS_BUCKETS: usize = 24 * 36;

/// Maximum number of flow rows returned in `Snapshot.flows`.
pub const MAX_SNAPSHOT_FLOWS: usize = 2000;
/// Grouping window (1 minute) used when compacting older closed flows to stay within `MAX_SNAPSHOT_FLOWS`.
pub const FLOW_GROUP_WINDOW_MS: u64 = 60_000;
/// Maximum number of compacted closed connection UUIDs tracked to prevent re-counting on subsequent polls.
pub const MAX_COMPACTED_IDS: usize = 8192;

/// Floor a UTC epoch millisecond timestamp to the start of its UTC hour.
pub fn hour_start(ts_ms: u64) -> u64 {
    (ts_ms / HOUR_MS) * HOUR_MS
}

/// Bounded 35-day aggregate hourly byte tracker (UTC hour starts, oldest first).
///
/// Tracks only aggregate byte totals per UTC hour — never domains, routes, or per-connection data.
#[derive(Debug, Default, Clone)]
pub struct HourlyTracker {
    buckets: BTreeMap<u64, (u64, u64)>,
}

impl HourlyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace in-memory buckets with persisted hourly entries, pruning entries outside the 35-day window.
    pub fn load_from(&mut self, hours: Vec<Hour>, now_ms: u64) {
        self.buckets.clear();
        for h in hours {
            if h.at == 0 || (h.uploaded == 0 && h.downloaded == 0) {
                continue;
            }
            let at = hour_start(h.at);
            let entry = self.buckets.entry(at).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(h.uploaded);
            entry.1 = entry.1.saturating_add(h.downloaded);
        }
        self.prune(now_ms);
    }

    /// Add actual observed byte deltas to the UTC hour bucket containing `now_ms`.
    /// Returns `true` if any non-zero delta was recorded.
    pub fn add_delta(&mut self, now_ms: u64, delta_up: u64, delta_down: u64) -> bool {
        if delta_up == 0 && delta_down == 0 {
            return false;
        }
        let at = hour_start(now_ms);
        let entry = self.buckets.entry(at).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(delta_up);
        entry.1 = entry.1.saturating_add(delta_down);
        self.prune(now_ms);
        true
    }

    /// Remove buckets older than 35 days relative to `now_ms` and enforce the hard bucket cap.
    pub fn prune(&mut self, now_ms: u64) {
        let cutoff = hour_start(now_ms).saturating_sub(HOURS_RETENTION_MS);
        self.buckets
            .retain(|&at, &mut (up, down)| at >= cutoff && (up > 0 || down > 0));
        while self.buckets.len() > MAX_HOURS_BUCKETS {
            if let Some(&oldest) = self.buckets.keys().next() {
                self.buckets.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Return oldest-first hourly buckets within the 35-day retention window.
    pub fn snapshot(&self, now_ms: u64) -> Vec<Hour> {
        let cutoff = hour_start(now_ms).saturating_sub(HOURS_RETENTION_MS);
        self.buckets
            .range(cutoff..)
            .filter(|&(_, &(up, down))| up > 0 || down > 0)
            .map(|(&at, &(uploaded, downloaded))| Hour {
                at,
                uploaded,
                downloaded,
            })
            .collect()
    }

    pub fn clear(&mut self) {
        self.buckets.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

/// Tracks cumulative session counters independently of server reporting consent so local
/// hourly totals always capture exact byte deltas without double counting or pre-auth backfill.
#[derive(Debug, Clone)]
pub struct TrafficDeltaTracker {
    connected_at: u64,
    last_uploaded: u64,
    last_downloaded: u64,
}

impl TrafficDeltaTracker {
    /// Observe current tunnel counters and return `(delta_uploaded, delta_downloaded)`.
    ///
    /// When `baseline_only` is `true` (first observation of an already-connected tunnel on startup
    /// or right at login), initializes the baseline to current counters and returns `(0, 0)` so
    /// prior/pre-authorization bytes are never backfilled or double-counted.
    pub fn observe(
        slot: &mut Option<Self>,
        connected_at: u64,
        uploaded: u64,
        downloaded: u64,
        baseline_only: bool,
    ) -> (u64, u64) {
        if let Some(prev) = slot.as_mut() {
            if prev.connected_at != connected_at {
                // Distinct new tunnel session: counters reset to 0 on connect.
                prev.connected_at = connected_at;
                prev.last_uploaded = uploaded;
                prev.last_downloaded = downloaded;
                return if baseline_only {
                    (0, 0)
                } else {
                    (uploaded, downloaded)
                };
            }

            let delta_up = if uploaded >= prev.last_uploaded {
                uploaded - prev.last_uploaded
            } else {
                // Counter reset mid-session (e.g. engine reload restarted counters).
                uploaded
            };
            let delta_down = if downloaded >= prev.last_downloaded {
                downloaded - prev.last_downloaded
            } else {
                downloaded
            };

            prev.last_uploaded = uploaded;
            prev.last_downloaded = downloaded;
            if baseline_only {
                (0, 0)
            } else {
                (delta_up, delta_down)
            }
        } else {
            *slot = Some(Self {
                connected_at,
                last_uploaded: uploaded,
                last_downloaded: downloaded,
            });
            if baseline_only {
                (0, 0)
            } else {
                (uploaded, downloaded)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GroupKey {
    minute_bucket: u64,
    domain: String,
    rule: String,
    policy: String,
    outbound: String,
    network: Option<String>,
    status: Option<String>,
}

impl GroupKey {
    fn from_row(row: &FlowRow) -> Self {
        let ts = row.recency_ts();
        Self {
            minute_bucket: ts / FLOW_GROUP_WINDOW_MS,
            domain: row.domain.clone(),
            rule: row.rule.clone(),
            policy: row.policy.clone(),
            outbound: row.outbound.clone(),
            network: row.network.clone(),
            status: row.status.clone(),
        }
    }

    fn stable_id(&self) -> String {
        let mut buf = Vec::with_capacity(
            40 + self.domain.len() + self.rule.len() + self.policy.len() + self.outbound.len(),
        );
        buf.extend_from_slice(b"dingo-flow-grp-v1\n");
        buf.extend_from_slice(&self.minute_bucket.to_le_bytes());
        buf.push(0);
        buf.extend_from_slice(self.domain.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.rule.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.policy.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.outbound.as_bytes());
        buf.push(0);
        if let Some(net) = self.network.as_deref() {
            buf.extend_from_slice(net.as_bytes());
        }
        buf.push(0);
        if let Some(st) = self.status.as_deref() {
            buf.extend_from_slice(st.as_bytes());
        }
        let digest = sha256(&buf);
        let mut hex = String::with_capacity(24);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!("grp:{}:{hex}", self.minute_bucket)
    }
}

#[derive(Debug, Default)]
struct CompactedIdRing {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl CompactedIdRing {
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if self.set.insert(id.clone()) {
            self.order.push_back(id);
            while self.order.len() > MAX_COMPACTED_IDS {
                if let Some(oldest) = self.order.pop_front() {
                    self.set.remove(&oldest);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum FlowSessionState {
    #[default]
    None,
    Active {
        connected_at: Option<u64>,
    },
    Ended {
        connected_at: Option<u64>,
    },
}

/// Bounded in-memory local TCP flow history tracker.
///
/// Merges cumulative per-connection counters by stable UUID from `HostResponse.flows`,
/// reconciles live (`endedAt == 0`) → closed (`endedAt > 0`) transitions without double counting,
/// compacts older closed rows into `(minute, domain, rule, policy, outbound)` groups when needed
/// to stay within `MAX_SNAPSHOT_FLOWS`, and signals `partial` on engine sampling or native truncation.
///
/// Never persisted to disk and never leaked across accounts or post-logout.
#[derive(Debug, Default)]
pub struct FlowTracker {
    active: HashMap<String, FlowRow>,
    active_last_poll: HashMap<String, u64>,
    closed: HashMap<String, FlowRow>,
    grouped: HashMap<GroupKey, FlowRow>,
    compacted_ids: CompactedIdRing,
    poll_seq: u64,
    active_tcp: u64,
    engine_partial: bool,
    truncated: bool,
    active_truncated: bool,
    session_state: FlowSessionState,
}

impl FlowTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn reset_data(&mut self) {
        self.active.clear();
        self.active_last_poll.clear();
        self.closed.clear();
        self.grouped.clear();
        self.compacted_ids.clear();
        self.poll_seq = 0;
        self.active_tcp = 0;
        self.engine_partial = false;
        self.truncated = false;
        self.active_truncated = false;
    }

    pub fn clear(&mut self) {
        self.reset_data();
        self.session_state = FlowSessionState::None;
    }

    pub fn is_session_ended(&self) -> bool {
        matches!(self.session_state, FlowSessionState::Ended { .. })
    }

    /// Track connected tunnel session boundaries by lifecycle and `connected_at`.
    ///
    /// Clears prior session flows, deduplication state (`compacted_ids`), and `partial` flags
    /// whenever a genuinely new tunnel session starts (after a prior session disconnected, or when
    /// `connected_at` changes to a new non-zero timestamp). Preserves state across config reloads
    /// or transient status query errors belonging to the same tunnel session.
    ///
    /// Returns `true` if a new tunnel session started and previous flow state was cleared.
    pub fn observe_connected_session(&mut self, connected_at: Option<u64>) -> bool {
        let normalized = connected_at.filter(|&ts| ts > 0);
        match self.session_state {
            FlowSessionState::None => {
                self.session_state = FlowSessionState::Active {
                    connected_at: normalized,
                };
                false
            }
            FlowSessionState::Ended { .. } => {
                self.reset_data();
                self.session_state = FlowSessionState::Active {
                    connected_at: normalized,
                };
                true
            }
            FlowSessionState::Active {
                connected_at: prev_at,
            } => match (prev_at, normalized) {
                (Some(prev), Some(curr)) if prev != curr => {
                    self.reset_data();
                    self.session_state = FlowSessionState::Active {
                        connected_at: Some(curr),
                    };
                    true
                }
                (None, Some(curr)) => {
                    self.session_state = FlowSessionState::Active {
                        connected_at: Some(curr),
                    };
                    false
                }
                _ => false,
            },
        }
    }

    /// Finalize active flows on disconnect and mark the session as ended while keeping finalized
    /// rows and `partial` visible until the next tunnel session connects.
    pub fn observe_disconnected(&mut self, now_ms: u64) {
        self.finalize_active(now_ms);
        match self.session_state {
            FlowSessionState::Active { connected_at } => {
                self.session_state = FlowSessionState::Ended { connected_at };
            }
            FlowSessionState::None => {
                if !self.closed.is_empty() || !self.grouped.is_empty() || self.is_partial() {
                    self.session_state = FlowSessionState::Ended { connected_at: None };
                }
            }
            FlowSessionState::Ended { .. } => {}
        }
    }

    pub fn active_tcp(&self) -> u64 {
        self.active_tcp
    }

    pub fn is_partial(&self) -> bool {
        self.engine_partial || self.truncated || self.active_truncated
    }

    /// Whether the active flow set itself is incomplete due to engine sampling or active truncation.
    pub fn is_active_partial(&self) -> bool {
        self.engine_partial || self.active_truncated
    }

    /// Finalize all currently tracked active flows as closed (e.g. on disconnect or new session)
    /// while retaining closed flows for the signed-in account's local history view.
    pub fn finalize_active(&mut self, now_ms: u64) {
        self.active_tcp = 0;
        if self.active.is_empty() {
            return;
        }
        let drained: Vec<(String, FlowRow)> = self.active.drain().collect();
        self.active_last_poll.clear();
        for (id, mut row) in drained {
            row.ended_at = now_ms.max(row.started_at).max(1);
            if row.status.as_deref() == Some("active") {
                row.status = None;
            }
            self.upsert_closed(id, row);
        }
        self.enforce_bounds();
    }

    /// Ingest one connected status snapshot's `active_tcp`, `flows`, and `partial` from ENGINE.
    pub fn ingest_connected(
        &mut self,
        reported_active_tcp: u64,
        incoming_flows: &[FlowRow],
        engine_partial: bool,
        now_ms: u64,
    ) {
        self.poll_seq = self.poll_seq.saturating_add(1);
        let seq = self.poll_seq;
        if engine_partial {
            self.engine_partial = true;
        }

        let mut seen_active_in_poll: HashSet<String> = HashSet::new();
        let mut active_rows_in_poll: u64 = 0;

        for raw in incoming_flows {
            let Some(mut row) = raw.sanitize() else {
                continue;
            };
            if row.is_active() {
                active_rows_in_poll = active_rows_in_poll.saturating_add(1);
                // Ignore stale active update if this UUID was already closed or compacted.
                if self.closed.contains_key(&row.id) || self.compacted_ids.contains(&row.id) {
                    continue;
                }
                let id = row.id.clone();
                seen_active_in_poll.insert(id.clone());
                self.active_last_poll.insert(id.clone(), seq);

                if let Some(existing) = self.active.get_mut(&id) {
                    merge_flow_in_place(existing, &row, false);
                } else {
                    if row.started_at == 0 {
                        row.started_at = now_ms;
                    }
                    self.active.insert(id, row);
                }
            } else {
                // Closed flow: promote out of `active` if previously live, then merge into `closed`.
                if self.compacted_ids.contains(&row.id) {
                    self.active.remove(&row.id);
                    self.active_last_poll.remove(&row.id);
                    continue;
                }
                let id = row.id.clone();
                if let Some(prev_active) = self.active.remove(&id) {
                    self.active_last_poll.remove(&id);
                    let mut merged = prev_active;
                    merge_flow_in_place(&mut merged, &row, true);
                    self.upsert_closed(id, merged);
                } else {
                    self.upsert_closed(id, row);
                }
            }
        }

        // Reconcile previously-active flows that disappeared from this poll.
        if !engine_partial {
            // Engine sent an un-truncated active set: any active ID absent from this poll has closed.
            let missing: Vec<String> = self
                .active
                .keys()
                .filter(|id| !seen_active_in_poll.contains(*id))
                .cloned()
                .collect();
            for id in missing {
                if let Some(mut row) = self.active.remove(&id) {
                    self.active_last_poll.remove(&id);
                    row.ended_at = now_ms.max(row.started_at).max(1);
                    if row.status.as_deref() == Some("active") {
                        row.status = None;
                    }
                    self.upsert_closed(id, row);
                }
            }
        } else if reported_active_tcp == 0 && active_rows_in_poll == 0 {
            self.finalize_active(now_ms);
        } else {
            // Under engine sampling, keep unseen active rows up to the reported active cap,
            // closing the oldest-unseen excess so stale connections don't linger indefinitely.
            let cap = (reported_active_tcp as usize)
                .max(active_rows_in_poll as usize)
                .min(MAX_SNAPSHOT_FLOWS);
            if self.active.len() > cap {
                let mut candidates: Vec<(String, u64, u64)> = self
                    .active
                    .iter()
                    .filter(|(id, _)| !seen_active_in_poll.contains(*id))
                    .map(|(id, row)| {
                        let last_seen = self.active_last_poll.get(id).copied().unwrap_or(0);
                        (id.clone(), last_seen, row.started_at)
                    })
                    .collect();
                candidates.sort_by_key(|&(_, last_seen, started)| (last_seen, started));
                let excess = self.active.len().saturating_sub(cap);
                for (id, _, _) in candidates.into_iter().take(excess) {
                    if let Some(mut row) = self.active.remove(&id) {
                        self.active_last_poll.remove(&id);
                        row.ended_at = now_ms.max(row.started_at).max(1);
                        if row.status.as_deref() == Some("active") {
                            row.status = None;
                        }
                        self.upsert_closed(id, row);
                    }
                }
            }
        }

        self.active_tcp = reported_active_tcp.max(active_rows_in_poll);
        self.enforce_bounds();
    }

    fn upsert_closed(&mut self, id: String, row: FlowRow) {
        if self.compacted_ids.contains(&id) {
            return;
        }
        if let Some(existing) = self.closed.get_mut(&id) {
            merge_flow_in_place(existing, &row, true);
        } else {
            self.closed.insert(id, row);
        }
    }

    /// Enforce `active.len() + closed.len() + grouped.len() <= MAX_SNAPSHOT_FLOWS`.
    ///
    /// First compacts older individual closed rows into per-minute tuple groups (preserving
    /// all byte totals and connection counts); if still over budget, evicts oldest grouped rows
    /// (or oldest active rows if active alone exceeds cap) and marks `truncated = true`.
    fn enforce_bounds(&mut self) {
        // Stage 0: if active alone exceeds MAX_SNAPSHOT_FLOWS, drop oldest active rows & mark truncated.
        if self.active.len() > MAX_SNAPSHOT_FLOWS {
            let mut by_age: Vec<(String, u64)> = self
                .active
                .iter()
                .map(|(id, r)| (id.clone(), r.started_at))
                .collect();
            by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let excess = self.active.len() - MAX_SNAPSHOT_FLOWS;
            for (id, _) in by_age.into_iter().take(excess) {
                self.active.remove(&id);
                self.active_last_poll.remove(&id);
            }
            self.truncated = true;
            self.active_truncated = true;
        }

        let total = self.active.len() + self.closed.len() + self.grouped.len();
        if total <= MAX_SNAPSHOT_FLOWS {
            return;
        }

        // Stage 1: compact oldest individual closed rows into grouped buckets until within budget
        // (or until no individual closed rows remain).
        if !self.closed.is_empty() {
            let mut closed_by_age: Vec<(String, u64)> = self
                .closed
                .iter()
                .map(|(id, r)| (id.clone(), r.recency_ts()))
                .collect();
            // Oldest first so newest individual connections stay ungrouped.
            closed_by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

            for (id, _) in closed_by_age {
                if self.active.len() + self.closed.len() + self.grouped.len() <= MAX_SNAPSHOT_FLOWS {
                    break;
                }
                if let Some(row) = self.closed.remove(&id) {
                    self.compacted_ids.insert(id);
                    let key = GroupKey::from_row(&row);
                    if let Some(group) = self.grouped.get_mut(&key) {
                        if row.started_at > 0
                            && (group.started_at == 0 || row.started_at < group.started_at)
                        {
                            group.started_at = row.started_at;
                        }
                        group.ended_at = group.ended_at.max(row.ended_at);
                        group.uploaded = group.uploaded.saturating_add(row.uploaded);
                        group.downloaded = group.downloaded.saturating_add(row.downloaded);
                        group.count = group.count.saturating_add(row.count.max(1));
                        // Do not fabricate an averaged latency across grouped connections.
                        group.latency_ms = None;
                    } else {
                        let group_id = key.stable_id();
                        let count = row.count.max(1);
                        self.grouped.insert(
                            key,
                            FlowRow {
                                id: group_id,
                                started_at: row.started_at,
                                ended_at: row.ended_at.max(row.started_at).max(1),
                                domain: row.domain,
                                rule: row.rule,
                                policy: row.policy,
                                outbound: row.outbound,
                                uploaded: row.uploaded,
                                downloaded: row.downloaded,
                                count,
                                network: row.network,
                                status: row.status,
                                latency_ms: if count == 1 { row.latency_ms } else { None },
                            },
                        );
                    }
                }
            }
        }

        // Stage 2: if still over MAX_SNAPSHOT_FLOWS, drop oldest grouped rows (keeping recent timestamps)
        // and mark `truncated = true`.
        let total = self.active.len() + self.closed.len() + self.grouped.len();
        if total > MAX_SNAPSHOT_FLOWS {
            let excess = total - MAX_SNAPSHOT_FLOWS;
            let mut groups_by_age: Vec<(GroupKey, u64, String)> = self
                .grouped
                .iter()
                .map(|(k, r)| (k.clone(), r.recency_ts(), r.id.clone()))
                .collect();
            groups_by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
            for (k, _, _) in groups_by_age.into_iter().take(excess) {
                self.grouped.remove(&k);
            }
            self.truncated = true;
        }
    }

    /// Return currently active flows (`ended_at == 0`), newest first.
    pub fn active_flows(&self) -> Vec<FlowRow> {
        let mut active_rows: Vec<FlowRow> = self.active.values().cloned().collect();
        active_rows.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        active_rows
    }

    /// Return up to `MAX_SNAPSHOT_FLOWS` rows, newest first (active flows first, then closed/grouped).
    pub fn snapshot(&self) -> Vec<FlowRow> {
        let active_rows = self.active_flows();

        let mut closed_rows: Vec<FlowRow> =
            Vec::with_capacity(self.closed.len() + self.grouped.len());
        closed_rows.extend(self.closed.values().cloned());
        closed_rows.extend(self.grouped.values().cloned());
        closed_rows.sort_by(|a, b| {
            b.recency_ts()
                .cmp(&a.recency_ts())
                .then_with(|| b.started_at.cmp(&a.started_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut out = Vec::with_capacity(
            (active_rows.len() + closed_rows.len()).min(MAX_SNAPSHOT_FLOWS),
        );
        out.extend(active_rows);
        out.extend(closed_rows);
        out.truncate(MAX_SNAPSHOT_FLOWS);
        out
    }
}

fn merge_flow_in_place(existing: &mut FlowRow, incoming: &FlowRow, closed: bool) {
    if incoming.started_at > 0
        && (existing.started_at == 0 || incoming.started_at < existing.started_at)
    {
        existing.started_at = incoming.started_at;
    }
    if closed {
        let best_end = existing.ended_at.max(incoming.ended_at).max(existing.started_at);
        existing.ended_at = best_end.max(1);
    } else {
        existing.ended_at = 0;
    }
    // Engine counters are cumulative per connection UUID: monotonic max prevents double counting.
    existing.uploaded = existing.uploaded.max(incoming.uploaded);
    existing.downloaded = existing.downloaded.max(incoming.downloaded);
    if !incoming.domain.is_empty() {
        existing.domain = incoming.domain.clone();
    }
    if !incoming.rule.is_empty() {
        existing.rule = incoming.rule.clone();
    }
    if !incoming.policy.is_empty() {
        existing.policy = incoming.policy.clone();
    } else if existing.policy.is_empty() && !existing.rule.is_empty() {
        existing.policy = existing.rule.clone();
    }
    if !incoming.outbound.is_empty() {
        existing.outbound = incoming.outbound.clone();
    }
    if incoming.network.is_some() {
        existing.network = incoming.network.clone();
    }
    if closed {
        if incoming
            .status
            .as_deref()
            .is_some_and(|s| s != "active")
        {
            existing.status = incoming.status.clone();
        } else if existing.status.as_deref() == Some("active") {
            existing.status = None;
        }
    } else if incoming.status.is_some() {
        existing.status = incoming.status.clone();
    }
    if incoming.latency_ms.is_some() {
        existing.latency_ms = incoming.latency_ms;
    }
    existing.count = existing.count.max(incoming.count).max(1);
}
