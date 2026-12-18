use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{
    AdapterInfo, AdapterRef, AddressFamily, DnsConfig, DnsRecord, InterfaceMetric, Journal,
    MetricRecord, RouteEntry, RouteKey, RouteRecord, canonical_guid, derive_tun_dns_v4,
    derive_tun_dns_v6, dns_configs_equivalent, guids_equal, is_split_default_route,
    pick_primary_default_adapter,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTargetMode {
    /// Point DNS at the in-TUN peer address derived from the `Dingo` adapter's
    /// subnet (e.g. `172.19.0.2` / `fd6d:6577::2`), intercepted by lwIP
    /// `dns-hijack` with no port-53 loopback listener.
    InTunPeer,
    /// Point DNS at loopback (`127.0.0.1` / `::1`) when upstream `local_dns`
    /// is kept enabled by the engine.
    #[allow(dead_code)]
    Loopback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryPolicy {
    pub dns_mode: DnsTargetMode,
    /// Whether `connected()` also redirects the single best-metric non-Dingo
    /// default-route adapter (in addition to `Dingo` itself) to avoid Windows
    /// SMHNR races against on-link LAN DNS servers. Unrelated adapters
    /// (Docker, WSL, Hyper-V, Bluetooth, secondary VPNs, disconnected NICs)
    /// are never modified.
    pub include_primary_default_adapter: bool,
    /// Optional fixed low interface metric applied to the `Dingo` adapter so
    /// Windows DNS Client prefers it over physical adapters.
    pub dingo_interface_metric: Option<u32>,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            dns_mode: DnsTargetMode::InTunPeer,
            include_primary_default_adapter: true,
            dingo_interface_metric: Some(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// Target interface, per-family IP interface row, registry key, or route no
    /// longer exists (e.g. Win32 `ERROR_NOT_FOUND` 1168, `ERROR_FILE_NOT_FOUND`
    /// 2, `ERROR_PATH_NOT_FOUND` 3, or `ERROR_KEY_DELETED` 1018).
    NotFound(String),
    /// Any other backend error that must never be treated as an expected
    /// ephemeral-adapter disappearance.
    Other(String),
}

impl BackendError {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl From<BackendError> for String {
    fn from(err: BackendError) -> Self {
        err.to_string()
    }
}

pub trait NetworkBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError>;
    fn list_routes(&self) -> Result<Vec<RouteEntry>, BackendError>;
    /// Authoritative per-family IP interface check verifying both `(LUID -> GUID)`
    /// binding and live presence of the per-family IP interface row (e.g.
    /// `ConvertInterfaceLuidToGuid` + `GetIpInterfaceEntry`), independent of
    /// potentially stale or ghost `GetAdaptersAddresses` entries.
    fn ip_interface_exists(
        &self,
        guid: &str,
        luid: u64,
        family: AddressFamily,
    ) -> Result<bool, BackendError>;
    fn read_dns(&self, guid: &str, family: AddressFamily) -> Result<DnsConfig, BackendError>;
    fn write_dns(
        &self,
        guid: &str,
        family: AddressFamily,
        cfg: &DnsConfig,
    ) -> Result<(), BackendError>;
    fn read_metric(&self, luid: u64, family: AddressFamily) -> Result<InterfaceMetric, BackendError>;
    fn write_metric(
        &self,
        luid: u64,
        family: AddressFamily,
        metric: InterfaceMetric,
    ) -> Result<(), BackendError>;
    fn delete_route(&self, route: &RouteRecord) -> Result<(), BackendError>;
    fn flush_dns_cache(&self);
}

pub trait JournalStore {
    fn load(&self) -> Result<Option<Journal>, String>;
    fn save(&self, journal: &Journal) -> Result<(), String>;
    fn remove(&self) -> Result<(), String>;
}

/// Prepare a durable ownership journal before starting the engine.
///
/// If a journal from an earlier unclean shutdown already exists, `restore_with`
/// runs first so the user's original DNS and routing state is never overwritten
/// by a stale Dingo session.
pub fn prepare_with<B: NetworkBackend, S: JournalStore>(
    backend: &B,
    store: &S,
    now_ms: u64,
    pid: u32,
) -> Result<(), String> {
    if store.load()?.is_some() {
        restore_with(backend, store)?;
    }

    let adapters = backend.list_adapters()?;

    let mut journal = Journal::new(now_ms, pid);
    journal.baseline_adapters = Some(
        adapters
            .iter()
            .map(|a| AdapterRef {
                guid: canonical_or_raw(&a.guid),
                luid: a.luid,
                alias: a.alias.clone(),
            })
            .collect(),
    );

    // Record pre-existing non-local routes on any adapter carrying the "Dingo"
    // alias without deleting or mutating anything. Pre-existing routes are kept
    // as baseline so neither `connected()` nor `restore()` removes them.
    let same_name_adapters: Vec<&AdapterInfo> =
        adapters.iter().filter(|a| a.has_dingo_alias()).collect();
    if !same_name_adapters.is_empty() {
        let routes = backend.list_routes()?;
        let mut baseline_routes = Vec::new();
        for adapter in same_name_adapters {
            baseline_routes.extend(collect_dingo_routes(&routes, &adapter.guid, adapter.luid));
        }
        journal.baseline_dingo_routes = baseline_routes;
    }

    store.save(&journal)
}

/// Inspect the running `Dingo` adapter after engine start, apply minimal
/// journal-backed DNS (and optional metric) configuration, and record all
/// routes installed on the `Dingo` adapter for crash recovery.
///
/// Safe to call repeatedly (e.g. after `reload()`): existing journaled
/// `original` values are preserved and never overwritten with Dingo's own
/// settings.
pub fn connected_with<B: NetworkBackend, S: JournalStore>(
    backend: &B,
    store: &S,
    policy: RecoveryPolicy,
    now_ms: u64,
    pid: u32,
) -> Result<(), String> {
    let mut journal = match store.load()? {
        Some(j) => j,
        None => Journal::new(now_ms, pid),
    };
    journal.updated_at_ms = now_ms;
    journal.session_pid = pid;

    let adapters = backend.list_adapters()?;
    let dingo = find_dingo_tun(&adapters, journal.dingo_adapter.as_ref())?.clone();
    let dingo_guid = canonical_or_raw(&dingo.guid);

    let previous_dingo = journal.dingo_adapter.clone();
    let dingo_ref = AdapterRef {
        guid: dingo_guid.clone(),
        luid: dingo.luid,
        alias: dingo.alias.clone(),
    };
    if journal.dingo_adapter.as_ref() != Some(&dingo_ref) {
        journal.dingo_adapter = Some(dingo_ref);
        store.save(&journal)?;
    }

    let (dns_v4, dns_v6) = match policy.dns_mode {
        DnsTargetMode::InTunPeer => (
            derive_tun_dns_v4(&dingo.ipv4_addrs).map(IpAddr::V4),
            derive_tun_dns_v6(&dingo.ipv6_addrs).map(IpAddr::V6),
        ),
        DnsTargetMode::Loopback => (
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ),
    };

    let routes = backend.list_routes()?;

    // Build ordered, deduplicated list of (adapter, family, target_dns_ip).
    let mut targets: Vec<(&AdapterInfo, AddressFamily, IpAddr)> = Vec::new();
    let mut seen_targets: HashSet<(String, AddressFamily)> = HashSet::new();

    if let Some(ip) = dns_v4 {
        seen_targets.insert((dingo_guid.clone(), AddressFamily::Ipv4));
        targets.push((&dingo, AddressFamily::Ipv4, ip));
    }
    if let Some(ip) = dns_v6 {
        seen_targets.insert((dingo_guid.clone(), AddressFamily::Ipv6));
        targets.push((&dingo, AddressFamily::Ipv6, ip));
    }

    if policy.include_primary_default_adapter {
        if let Some(ip) = dns_v4 {
            if let Some(primary) =
                pick_primary_default_adapter(&adapters, &routes, AddressFamily::Ipv4, dingo.luid, |luid| {
                    backend
                        .read_metric(luid, AddressFamily::Ipv4)
                        .map(|m| m.metric)
                        .unwrap_or(0)
                })
            {
                if seen_targets.insert((canonical_or_raw(&primary.guid), AddressFamily::Ipv4)) {
                    targets.push((primary, AddressFamily::Ipv4, ip));
                }
            }
        }
        if let Some(ip) = dns_v6 {
            if let Some(primary) =
                pick_primary_default_adapter(&adapters, &routes, AddressFamily::Ipv6, dingo.luid, |luid| {
                    backend
                        .read_metric(luid, AddressFamily::Ipv6)
                        .map(|m| m.metric)
                        .unwrap_or(0)
                })
            {
                if seen_targets.insert((canonical_or_raw(&primary.guid), AddressFamily::Ipv6)) {
                    targets.push((primary, AddressFamily::Ipv6, ip));
                }
            }
        }
    }

    let mut dns_changed = false;

    // On reload (e.g. `ipv6: true -> false` or primary default route switch),
    // restore any previously journaled DNS records that are no longer targeted
    // so an adapter is never left pointing at an unreachable in-TUN DNS IP.
    let mut kept_dns = Vec::with_capacity(journal.dns_records.len());
    let mut dns_removed = false;
    for rec in journal.dns_records.drain(..) {
        let same_adapter =
            has_matching_adapter(&adapters, &rec.interface_guid, rec.interface_luid);
        if same_adapter && seen_targets.contains(&(canonical_or_raw(&rec.interface_guid), rec.family)) {
            kept_dns.push(rec);
            continue;
        }
        dns_removed = true;
        if !same_adapter {
            continue;
        }
        match backend.read_dns(&rec.interface_guid, rec.family) {
            Ok(current) => {
                if !dns_configs_equivalent(&current, &rec.original)
                    && dns_configs_equivalent(&current, &rec.applied)
                {
                    match backend.write_dns(&rec.interface_guid, rec.family, &rec.original) {
                        Ok(()) => dns_changed = true,
                        Err(err)
                            if err.is_not_found()
                                && is_known_dingo_family_gone(
                                    backend,
                                    journal.dingo_adapter.as_ref(),
                                    previous_dingo.as_ref(),
                                    &rec.interface_guid,
                                    rec.interface_luid,
                                    rec.family,
                                ) => {}
                        Err(_) => kept_dns.push(rec),
                    }
                }
            }
            Err(err)
                if err.is_not_found()
                    && is_known_dingo_family_gone(
                        backend,
                        journal.dingo_adapter.as_ref(),
                        previous_dingo.as_ref(),
                        &rec.interface_guid,
                        rec.interface_luid,
                        rec.family,
                    ) => {}
            Err(_) => kept_dns.push(rec),
        }
    }
    journal.dns_records = kept_dns;
    if dns_removed {
        store.save(&journal)?;
    }
    for (adapter, family, target_ip) in targets {
        let desired = DnsConfig::static_single(target_ip);
        let current = backend.read_dns(&adapter.guid, family)?;

        if let Some(existing) = journal.dns_records.iter_mut().find(|r| {
            guids_equal(&r.interface_guid, &adapter.guid)
                && r.interface_luid == adapter.luid
                && r.family == family
        }) {
            // Never overwrite `existing.original`.
            let needs_save = !dns_configs_equivalent(&existing.applied, &desired);
            let needs_write = !dns_configs_equivalent(&current, &desired);
            if needs_save {
                existing.applied = desired.clone();
                store.save(&journal)?;
            }
            if needs_write {
                backend.write_dns(&adapter.guid, family, &desired)?;
                dns_changed = true;
            }
            continue;
        }

        if dns_configs_equivalent(&current, &desired) {
            // Already matches desired (e.g. configured by the engine itself or
            // user). Do not claim ownership and do not mutate.
            continue;
        }

        // Journal-before-mutate: persist original and applied values before
        // touching the OS DNS setting.
        let record_index = journal.dns_records.len();
        journal.dns_records.push(DnsRecord {
            interface_guid: canonical_or_raw(&adapter.guid),
            interface_luid: adapter.luid,
            alias: adapter.alias.clone(),
            family,
            original: current.clone(),
            applied: desired.clone(),
        });
        store.save(&journal)?;

        if let Err(err) = backend.write_dns(&adapter.guid, family, &desired) {
            // If the OS setting is still unchanged, drop the uncommitted record
            // so the journal stays minimal.
            if let Ok(after) = backend.read_dns(&adapter.guid, family) {
                if dns_configs_equivalent(&after, &current) {
                    journal.dns_records.remove(record_index);
                    let _ = store.save(&journal);
                }
            }
            return Err(format!(
                "failed to set {} DNS on '{}' ({}): {err}",
                family.as_str(),
                adapter.alias,
                adapter.guid
            ));
        }
        dns_changed = true;
    }

    if let Some(target_metric) = policy.dingo_interface_metric {
        let mut active_metric_families = vec![AddressFamily::Ipv4];
        if dns_v6.is_some() {
            active_metric_families.push(AddressFamily::Ipv6);
        }
        // Release stale metric record if IPv6 was disabled during reload.
        let mut kept_metrics = Vec::with_capacity(journal.metric_records.len());
        let mut metric_removed = false;
        for rec in journal.metric_records.drain(..) {
            let same_adapter =
                has_matching_adapter(&adapters, &rec.interface_guid, rec.interface_luid);
            if same_adapter
                && guids_equal(&rec.interface_guid, &dingo.guid)
                && rec.interface_luid == dingo.luid
                && active_metric_families.contains(&rec.family)
            {
                kept_metrics.push(rec);
                continue;
            }
            metric_removed = true;
            if !same_adapter {
                continue;
            }
            match backend.read_metric(rec.interface_luid, rec.family) {
                Ok(current) => {
                    if !current.use_automatic && current.metric == rec.applied_metric {
                        let restored = InterfaceMetric {
                            use_automatic: rec.original_automatic,
                            metric: if rec.original_automatic {
                                0
                            } else {
                                rec.original_metric
                            },
                        };
                        if let Err(err) =
                            backend.write_metric(rec.interface_luid, rec.family, restored)
                        {
                            if !(err.is_not_found()
                                && is_known_dingo_family_gone(
                                    backend,
                                    journal.dingo_adapter.as_ref(),
                                    previous_dingo.as_ref(),
                                    &rec.interface_guid,
                                    rec.interface_luid,
                                    rec.family,
                                ))
                            {
                                kept_metrics.push(rec);
                            }
                        }
                    }
                }
                Err(err)
                    if err.is_not_found()
                        && is_known_dingo_family_gone(
                            backend,
                            journal.dingo_adapter.as_ref(),
                            previous_dingo.as_ref(),
                            &rec.interface_guid,
                            rec.interface_luid,
                            rec.family,
                        ) => {}
                Err(_) => kept_metrics.push(rec),
            }
        }
        journal.metric_records = kept_metrics;
        if metric_removed {
            store.save(&journal)?;
        }

        for family in active_metric_families {
            apply_dingo_metric(backend, store, &mut journal, &dingo, family, target_metric)?;
        }
    }

    // Record all current non-local routes installed on the Dingo adapter that
    // were not present in the pre-start baseline (matched by GUID + LUID).
    let baseline: HashSet<RouteKey> = journal
        .baseline_dingo_routes
        .iter()
        .filter_map(RouteRecord::key)
        .collect();
    let mut recorded: HashSet<RouteKey> = journal
        .route_records
        .iter()
        .filter_map(RouteRecord::key)
        .collect();
    for rec in collect_dingo_routes(&routes, &dingo_guid, dingo.luid) {
        if let Some(key) = rec.key() {
            if !baseline.contains(&key) && recorded.insert(key) {
                journal.route_records.push(rec);
            }
        }
    }
    store.save(&journal)?;

    if dns_changed {
        backend.flush_dns_cache();
    }
    Ok(())
}

/// Idempotently restore all Dingo-owned network changes.
///
/// - When no journal exists, performs no network reads or mutations at all.
/// - When a journal exists, verifies that every recorded adapter's `(GUID, LUID)`
///   binding still matches a live adapter before touching DNS, metrics, or routes,
///   protecting against LUID reuse. Also verifies that DNS/metric settings still
///   match what Dingo applied before restoring them.
/// - For crashes between `prepare()` and `connected()`, only cleans stray `/1`
///   split-default routes on a `Dingo` Wintun TUN adapter matching the exact
///   interface type and fixed addresses that is proven to have been created after
///   `prepare()` (absent from `baseline_adapters`), never touching pre-existing
///   or same-name adapters.
/// - On partial failure, saves the remaining un-restored records back into the
///   journal and returns an error so retries or `--repair` can complete it.
pub fn restore_with<B: NetworkBackend, S: JournalStore>(
    backend: &B,
    store: &S,
) -> Result<(), String> {
    let Some(mut journal) = store.load()? else {
        return Ok(());
    };

    let adapters = backend.list_adapters()?;
    let routes = backend.list_routes()?;

    let mut errors: Vec<String> = Vec::new();
    let mut remaining_dns: Vec<DnsRecord> = Vec::new();
    let mut remaining_metrics: Vec<MetricRecord> = Vec::new();
    let mut remaining_routes: Vec<RouteRecord> = Vec::new();
    let mut dns_changed = false;

    for rec in journal.dns_records.drain(..) {
        if !has_matching_adapter(&adapters, &rec.interface_guid, rec.interface_luid) {
            // Adapter no longer exists or GUID/LUID binding changed.
            continue;
        }
        match backend.read_dns(&rec.interface_guid, rec.family) {
            Ok(current) => {
                if dns_configs_equivalent(&current, &rec.original) {
                    continue;
                }
                if !dns_configs_equivalent(&current, &rec.applied) {
                    // No longer matches what Dingo wrote; respect the external change.
                    continue;
                }
                match backend.write_dns(&rec.interface_guid, rec.family, &rec.original) {
                    Ok(()) => dns_changed = true,
                    Err(err) => {
                        if err.is_not_found()
                            && is_bound_dingo_family_gone(
                                backend,
                                journal.dingo_adapter.as_ref(),
                                &rec.interface_guid,
                                rec.interface_luid,
                                rec.family,
                            )
                        {
                            continue;
                        }
                        errors.push(format!(
                            "restore {} DNS on '{}' ({}): {err}",
                            rec.family.as_str(),
                            rec.alias,
                            rec.interface_guid
                        ));
                        remaining_dns.push(rec);
                    }
                }
            }
            Err(err) => {
                if err.is_not_found()
                    && is_bound_dingo_family_gone(
                        backend,
                        journal.dingo_adapter.as_ref(),
                        &rec.interface_guid,
                        rec.interface_luid,
                        rec.family,
                    )
                {
                    continue;
                }
                errors.push(format!(
                    "read {} DNS on '{}' ({}): {err}",
                    rec.family.as_str(),
                    rec.alias,
                    rec.interface_guid
                ));
                remaining_dns.push(rec);
            }
        }
    }

    for rec in journal.metric_records.drain(..) {
        if !has_matching_adapter(&adapters, &rec.interface_guid, rec.interface_luid) {
            // Adapter no longer exists or LUID was reused by a different GUID.
            continue;
        }
        match backend.read_metric(rec.interface_luid, rec.family) {
            Ok(current) => {
                let already_original = current.use_automatic == rec.original_automatic
                    && (rec.original_automatic || current.metric == rec.original_metric);
                if already_original {
                    continue;
                }
                if current.use_automatic || current.metric != rec.applied_metric {
                    // Externally modified; leave untouched.
                    continue;
                }
                let restored = InterfaceMetric {
                    use_automatic: rec.original_automatic,
                    metric: if rec.original_automatic {
                        0
                    } else {
                        rec.original_metric
                    },
                };
                if let Err(err) = backend.write_metric(rec.interface_luid, rec.family, restored) {
                    if err.is_not_found()
                        && is_bound_dingo_family_gone(
                            backend,
                            journal.dingo_adapter.as_ref(),
                            &rec.interface_guid,
                            rec.interface_luid,
                            rec.family,
                        )
                    {
                        continue;
                    }
                    errors.push(format!(
                        "restore {} metric on '{}' ({}): {err}",
                        rec.family.as_str(),
                        rec.alias,
                        rec.interface_guid
                    ));
                    remaining_metrics.push(rec);
                }
            }
            Err(err) => {
                if err.is_not_found()
                    && is_bound_dingo_family_gone(
                        backend,
                        journal.dingo_adapter.as_ref(),
                        &rec.interface_guid,
                        rec.interface_luid,
                        rec.family,
                    )
                {
                    continue;
                }
                errors.push(format!(
                    "read {} metric on '{}' ({}): {err}",
                    rec.family.as_str(),
                    rec.alias,
                    rec.interface_guid
                ));
                remaining_metrics.push(rec);
            }
        }
    }

    let mut handled_routes: HashSet<RouteKey> = HashSet::new();
    for rec in journal.route_records.drain(..) {
        if let Some(key) = rec.key() {
            handled_routes.insert(key);
        }
        if !has_matching_adapter(&adapters, &rec.interface_guid, rec.interface_luid) {
            // Adapter no longer exists or LUID was reused by a different GUID.
            continue;
        }
        let exists = routes.iter().any(|entry| rec.matches_entry(entry));
        if !exists {
            continue;
        }
        if let Err(err) = backend.delete_route(&rec) {
            if err.is_not_found()
                && is_bound_dingo_adapter(
                    journal.dingo_adapter.as_ref(),
                    &rec.interface_guid,
                    rec.interface_luid,
                )
                && is_dingo_route_gone(backend, &rec)
            {
                continue;
            }
            errors.push(format!(
                "delete route {}/{} on luid {}: {err}",
                rec.destination, rec.prefix_len, rec.interface_luid
            ));
            remaining_routes.push(rec);
        }
    }

    // Catch split-default routes on the Dingo TUN adapter if the process crashed
    // between `prepare()` and `connected()` finishing route snapshotting.
    // - Once `journal.dingo_adapter` is bound, only check that exact `(GUID, LUID)`
    //   live adapter (never a replacement adapter reusing the alias or LUID).
    // - While `journal.dingo_adapter` is `None`, only check an unambiguous live
    //   `Dingo` Wintun TUN adapter (`is_dingo_tun()`) whose GUID was absent from
    //   `prepare()`'s `baseline_adapters` snapshot.
    let baseline: HashSet<RouteKey> = journal
        .baseline_dingo_routes
        .iter()
        .filter_map(RouteRecord::key)
        .collect();
    let sweep_target: Option<&AdapterInfo> = if let Some(ref dingo_ref) = journal.dingo_adapter {
        adapters
            .iter()
            .find(|a| matches_adapter(a, &dingo_ref.guid, dingo_ref.luid) && a.is_dingo_tun())
    } else if let Some(ref baseline_adapters) = journal.baseline_adapters {
        let candidates: Vec<&AdapterInfo> = adapters
            .iter()
            .filter(|a| {
                a.is_dingo_tun() && !baseline_adapters.iter().any(|b| guids_equal(&b.guid, &a.guid))
            })
            .collect();
        if candidates.len() == 1 {
            Some(candidates[0])
        } else {
            None
        }
    } else {
        None
    };

    if let Some(target) = sweep_target {
        for entry in &routes {
            if entry.interface_luid != target.luid
                || entry.is_loopback
                || entry.is_local_or_auto
                || !is_split_default_route(entry.destination, entry.prefix_len)
            {
                continue;
            }
            let rec = RouteRecord::from_entry(entry, &target.guid);
            let Some(key) = rec.key() else {
                continue;
            };
            if baseline.contains(&key) || !handled_routes.insert(key) {
                continue;
            }
            if let Err(err) = backend.delete_route(&rec) {
                if err.is_not_found() && is_dingo_route_gone(backend, &rec) {
                    continue;
                }
                errors.push(format!(
                    "delete stray split-default route {}/{} on luid {}: {err}",
                    rec.destination, rec.prefix_len, rec.interface_luid
                ));
                remaining_routes.push(rec);
            }
        }
    }

    if dns_changed {
        backend.flush_dns_cache();
    }

    if remaining_dns.is_empty()
        && remaining_metrics.is_empty()
        && remaining_routes.is_empty()
        && errors.is_empty()
    {
        store.remove()?;
        Ok(())
    } else {
        journal.dns_records = remaining_dns;
        journal.metric_records = remaining_metrics;
        journal.route_records = remaining_routes;
        let _ = store.save(&journal);
        Err(errors.join("; "))
    }
}

fn apply_dingo_metric<B: NetworkBackend, S: JournalStore>(
    backend: &B,
    store: &S,
    journal: &mut Journal,
    dingo: &AdapterInfo,
    family: AddressFamily,
    target_metric: u32,
) -> Result<(), String> {
    let current = backend.read_metric(dingo.luid, family)?;
    let desired = InterfaceMetric {
        use_automatic: false,
        metric: target_metric,
    };

    if let Some(existing) = journal.metric_records.iter_mut().find(|r| {
        guids_equal(&r.interface_guid, &dingo.guid)
            && r.interface_luid == dingo.luid
            && r.family == family
    }) {
        if existing.applied_metric != target_metric {
            existing.applied_metric = target_metric;
            store.save(journal)?;
        }
        if current.use_automatic || current.metric != target_metric {
            backend.write_metric(dingo.luid, family, desired)?;
        }
        return Ok(());
    }

    if !current.use_automatic && current.metric == target_metric {
        return Ok(());
    }

    let idx = journal.metric_records.len();
    journal.metric_records.push(MetricRecord {
        interface_guid: canonical_or_raw(&dingo.guid),
        interface_luid: dingo.luid,
        alias: dingo.alias.clone(),
        family,
        original_automatic: current.use_automatic,
        original_metric: current.metric,
        applied_metric: target_metric,
    });
    store.save(journal)?;

    if let Err(err) = backend.write_metric(dingo.luid, family, desired) {
        if let Ok(after) = backend.read_metric(dingo.luid, family) {
            if after == current {
                journal.metric_records.remove(idx);
                let _ = store.save(journal);
            }
        }
        return Err(format!(
            "failed to set {} metric on '{}': {err}",
            family.as_str(),
            dingo.alias
        ));
    }
    Ok(())
}

fn canonical_or_raw(guid: &str) -> String {
    canonical_guid(guid).unwrap_or_else(|| guid.to_string())
}

fn matches_adapter(adapter: &AdapterInfo, guid: &str, luid: u64) -> bool {
    adapter.luid == luid && guids_equal(&adapter.guid, guid)
}

fn has_matching_adapter(adapters: &[AdapterInfo], guid: &str, luid: u64) -> bool {
    adapters.iter().any(|a| matches_adapter(a, guid, luid))
}

fn is_bound_dingo_adapter(dingo_adapter: Option<&AdapterRef>, guid: &str, luid: u64) -> bool {
    dingo_adapter.is_some_and(|dingo| dingo.luid == luid && guids_equal(&dingo.guid, guid))
}

fn is_bound_dingo_family_gone<B: NetworkBackend>(
    backend: &B,
    dingo_adapter: Option<&AdapterRef>,
    guid: &str,
    luid: u64,
    family: AddressFamily,
) -> bool {
    is_bound_dingo_adapter(dingo_adapter, guid, luid)
        && matches!(backend.ip_interface_exists(guid, luid, family), Ok(false))
}

fn is_known_dingo_family_gone<B: NetworkBackend>(
    backend: &B,
    current_dingo: Option<&AdapterRef>,
    previous_dingo: Option<&AdapterRef>,
    guid: &str,
    luid: u64,
    family: AddressFamily,
) -> bool {
    let matches_dingo = [current_dingo, previous_dingo]
        .into_iter()
        .flatten()
        .any(|d| d.luid == luid && guids_equal(&d.guid, guid));
    matches_dingo && matches!(backend.ip_interface_exists(guid, luid, family), Ok(false))
}

fn is_dingo_route_gone<B: NetworkBackend>(backend: &B, rec: &RouteRecord) -> bool {
    if let Some(family) = rec.family() {
        if matches!(
            backend.ip_interface_exists(&rec.interface_guid, rec.interface_luid, family),
            Ok(false)
        ) {
            return true;
        }
    }
    matches!(
        backend.list_routes(),
        Ok(current_routes) if !current_routes.iter().any(|entry| rec.matches_entry(entry))
    )
}

fn find_dingo_tun<'a>(
    adapters: &'a [AdapterInfo],
    previous_dingo: Option<&AdapterRef>,
) -> Result<&'a AdapterInfo, String> {
    let matches: Vec<&AdapterInfo> = adapters.iter().filter(|a| a.is_dingo_tun()).collect();
    if let Some(prev) = previous_dingo {
        if let Some(exact) = matches
            .iter()
            .find(|a| matches_adapter(a, &prev.guid, prev.luid))
        {
            return Ok(*exact);
        }
    }
    match matches.len() {
        0 => Err("Dingo TUN adapter not found".to_string()),
        1 => Ok(matches[0]),
        _ => Err("multiple matching Dingo TUN adapters found".to_string()),
    }
}

fn collect_dingo_routes(
    routes: &[RouteEntry],
    dingo_guid: &str,
    dingo_luid: u64,
) -> Vec<RouteRecord> {
    routes
        .iter()
        .filter(|r| r.interface_luid == dingo_luid && !r.is_loopback && !r.is_local_or_auto)
        .map(|r| RouteRecord::from_entry(r, dingo_guid))
        .collect()
}
