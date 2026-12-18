//! Windows network recovery library for Dingo.
//!
//! Maintains an atomic, durable, ACL-protected ownership journal under
//! `%ProgramData%\Dingo\recovery\journal.json` (restricted to `SYSTEM` and
//! `BUILTIN\Administrators`) so Dingo-owned DNS, interface metric, and routing
//! changes on Windows can be cleanly and idempotently restored on disconnect,
//! TTL expiry, service shutdown, service startup, or elevated `--repair` —
//! without touching unrelated host network state.

#![cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]

mod model;
mod ops;
mod store;
#[cfg(target_os = "windows")]
mod win;

#[cfg(target_os = "windows")]
use std::sync::Mutex;
#[cfg(target_os = "windows")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "windows")]
static PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// Create a durable ownership journal before starting the engine.
///
/// If a journal from an earlier unclean shutdown already exists, it is restored
/// first so the host's original DNS and routing state is never overwritten.
/// Never deletes pre-existing baseline routes or mutates network state when no
/// prior journal exists.
pub fn prepare() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let store = store::FileJournalStore::open_system_default()?;
        let _file_lock = store.acquire_lock()?;
        ops::prepare_with(&win::WindowsNetworkBackend, &store, now_unix_ms(), std::process::id())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("dingo-recovery is only supported on Windows".to_string())
    }
}

/// Inspect the `Dingo` TUN adapter after the engine starts, apply minimal
/// journal-backed DNS (and optional metric) settings if necessary, and record
/// Dingo-owned routes for crash recovery.
pub fn connected() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let store = store::FileJournalStore::open_system_default()?;
        let _file_lock = store.acquire_lock()?;
        ops::connected_with(
            &win::WindowsNetworkBackend,
            &store,
            ops::RecoveryPolicy::default(),
            now_unix_ms(),
            std::process::id(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("dingo-recovery is only supported on Windows".to_string())
    }
}

/// Idempotently restore all Dingo-owned DNS, metric, and routing changes.
///
/// Safe to invoke at service startup (before accepting client connections), on
/// disconnect/shutdown, and from elevated `--repair`. When no journal exists,
/// makes zero network changes. Never touches unrelated adapters, LUID-reused
/// adapters whose GUID changed, or settings modified externally after Dingo
/// applied its state.
pub fn restore() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let store = store::FileJournalStore::open_system_default()?;
        let _file_lock = store.acquire_lock()?;
        ops::restore_with(&win::WindowsNetworkBackend, &store)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("dingo-recovery is only supported on Windows".to_string())
    }
}

#[cfg(target_os = "windows")]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::model::{
        AdapterInfo, AddressFamily, DINGO_TUN_IPV4, DINGO_TUN_IPV6, DnsConfig,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, InterfaceMetric, Journal,
        MAX_JOURNAL_BYTES, RouteEntry, RouteRecord, canonical_guid, derive_tun_dns_v4,
        derive_tun_dns_v6, dns_configs_equivalent, is_split_default_route,
        pick_primary_default_adapter,
    };
    use crate::ops::{
        BackendError, DnsTargetMode, JournalStore, NetworkBackend, RecoveryPolicy, connected_with,
        prepare_with, restore_with,
    };
    use crate::store::{FileJournalStore, JOURNAL_FILE_NAME};

    const GUID_DINGO: &str = "{11111111-1111-1111-1111-111111111111}";
    const GUID_WIFI: &str = "{22222222-2222-2222-2222-222222222222}";
    const GUID_ETH: &str = "{33333333-3333-3333-3333-333333333333}";
    const GUID_DOCKER: &str = "{44444444-4444-4444-4444-444444444444}";
    const GUID_LOOPBACK: &str = "{55555555-5555-5555-5555-555555555555}";
    const GUID_OTHER: &str = "{66666666-6666-6666-6666-666666666666}";
    const GUID_DINGO_NEW: &str = "{77777777-7777-7777-7777-777777777777}";

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir() -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dingo-recovery-test-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[derive(Default)]
    struct MockState {
        adapters: Vec<AdapterInfo>,
        routes: Vec<RouteEntry>,
        dns: HashMap<(String, AddressFamily), DnsConfig>,
        metrics: HashMap<(u64, AddressFamily), InterfaceMetric>,
        /// `(luid, family)` pairs whose per-family IP interface row does not exist
        /// even if `adapters` still returns a ghost/non-present entry.
        missing_ip_interfaces: HashSet<(u64, AddressFamily)>,
        flush_count: u32,
        fail_read_dns: HashMap<(String, AddressFamily), BackendError>,
        fail_write_dns: Option<(String, AddressFamily)>,
        fail_write_dns_err: HashMap<(String, AddressFamily), BackendError>,
        fail_read_metric: HashMap<(u64, AddressFamily), BackendError>,
        fail_write_metric: HashMap<(u64, AddressFamily), BackendError>,
        fail_delete_route: HashMap<String, BackendError>,
        /// Destinations whose route should be removed from `routes` right as
        /// `delete_route` returns its injected error (simulating async removal).
        vanish_route_on_delete: HashSet<String>,
        write_dns_calls: Vec<(String, AddressFamily, DnsConfig)>,
        write_metric_calls: Vec<(u64, AddressFamily, InterfaceMetric)>,
        delete_route_calls: Vec<RouteRecord>,
    }

    struct MockBackend {
        state: RefCell<MockState>,
    }

    impl MockBackend {
        fn new(state: MockState) -> Self {
            Self {
                state: RefCell::new(state),
            }
        }
    }

    impl NetworkBackend for MockBackend {
        fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
            Ok(self.state.borrow().adapters.clone())
        }

        fn list_routes(&self) -> Result<Vec<RouteEntry>, BackendError> {
            Ok(self.state.borrow().routes.clone())
        }

        fn ip_interface_exists(
            &self,
            guid: &str,
            luid: u64,
            family: AddressFamily,
        ) -> Result<bool, BackendError> {
            let key = canonical_guid(guid).unwrap_or_else(|| guid.to_string());
            let st = self.state.borrow();
            let adapter_matches = st.adapters.iter().any(|a| {
                a.luid == luid
                    && canonical_guid(&a.guid).as_deref() == Some(key.as_str())
            });
            if !adapter_matches {
                return Ok(false);
            }
            Ok(!st.missing_ip_interfaces.contains(&(luid, family)))
        }

        fn read_dns(&self, guid: &str, family: AddressFamily) -> Result<DnsConfig, BackendError> {
            let key = canonical_guid(guid).unwrap_or_else(|| guid.to_string());
            let st = self.state.borrow();
            if let Some(err) = st.fail_read_dns.get(&(key.clone(), family)) {
                return Err(err.clone());
            }
            Ok(st
                .dns
                .get(&(key, family))
                .cloned()
                .unwrap_or(DnsConfig::Dhcp))
        }

        fn write_dns(
            &self,
            guid: &str,
            family: AddressFamily,
            cfg: &DnsConfig,
        ) -> Result<(), BackendError> {
            let key = canonical_guid(guid).unwrap_or_else(|| guid.to_string());
            let mut st = self.state.borrow_mut();
            st.write_dns_calls
                .push((key.clone(), family, cfg.clone()));
            if let Some(err) = st.fail_write_dns_err.get(&(key.clone(), family)) {
                return Err(err.clone());
            }
            if st
                .fail_write_dns
                .as_ref()
                .is_some_and(|(g, f)| g == &key && *f == family)
            {
                return Err(BackendError::Other("injected write_dns failure".to_string()));
            }
            st.dns.insert((key, family), cfg.clone());
            Ok(())
        }

        fn read_metric(
            &self,
            luid: u64,
            family: AddressFamily,
        ) -> Result<InterfaceMetric, BackendError> {
            let st = self.state.borrow();
            if let Some(err) = st.fail_read_metric.get(&(luid, family)) {
                return Err(err.clone());
            }
            if st.missing_ip_interfaces.contains(&(luid, family)) {
                return Err(BackendError::NotFound(format!(
                    "GetIpInterfaceEntry(luid={luid}) failed: 1168"
                )));
            }
            Ok(st
                .metrics
                .get(&(luid, family))
                .copied()
                .unwrap_or(InterfaceMetric {
                    use_automatic: true,
                    metric: 25,
                }))
        }

        fn write_metric(
            &self,
            luid: u64,
            family: AddressFamily,
            metric: InterfaceMetric,
        ) -> Result<(), BackendError> {
            let mut st = self.state.borrow_mut();
            st.write_metric_calls.push((luid, family, metric));
            if let Some(err) = st.fail_write_metric.get(&(luid, family)) {
                return Err(err.clone());
            }
            if st.missing_ip_interfaces.contains(&(luid, family)) {
                return Err(BackendError::NotFound(format!(
                    "GetIpInterfaceEntry(luid={luid}) failed: 1168"
                )));
            }
            st.metrics.insert((luid, family), metric);
            Ok(())
        }

        fn delete_route(&self, route: &RouteRecord) -> Result<(), BackendError> {
            let mut st = self.state.borrow_mut();
            st.delete_route_calls.push(route.clone());
            if st.vanish_route_on_delete.contains(&route.destination) {
                st.routes.retain(|r| !route.matches_entry(r));
            }
            if let Some(err) = st.fail_delete_route.get(&route.destination) {
                return Err(err.clone());
            }
            st.routes.retain(|r| !route.matches_entry(r));
            Ok(())
        }

        fn flush_dns_cache(&self) {
            self.state.borrow_mut().flush_count += 1;
        }
    }

    #[derive(Default)]
    struct MemStore {
        journal: RefCell<Option<Journal>>,
        save_count: RefCell<u32>,
    }

    impl JournalStore for MemStore {
        fn load(&self) -> Result<Option<Journal>, String> {
            Ok(self.journal.borrow().clone())
        }

        fn save(&self, journal: &Journal) -> Result<(), String> {
            journal.validate()?;
            *self.journal.borrow_mut() = Some(journal.clone());
            *self.save_count.borrow_mut() += 1;
            Ok(())
        }

        fn remove(&self) -> Result<(), String> {
            *self.journal.borrow_mut() = None;
            Ok(())
        }
    }

    fn route_v4(luid: u64, dest: &str, prefix: u8, hop: &str, metric: u32) -> RouteEntry {
        RouteEntry {
            interface_luid: luid,
            destination: IpAddr::V4(dest.parse().unwrap()),
            prefix_len: prefix,
            next_hop: IpAddr::V4(hop.parse().unwrap()),
            metric,
            is_loopback: false,
            is_local_or_auto: false,
        }
    }

    fn route_v6(luid: u64, dest: &str, prefix: u8, hop: &str, metric: u32) -> RouteEntry {
        RouteEntry {
            interface_luid: luid,
            destination: IpAddr::V6(dest.parse().unwrap()),
            prefix_len: prefix,
            next_hop: IpAddr::V6(hop.parse().unwrap()),
            metric,
            is_loopback: false,
            is_local_or_auto: false,
        }
    }

    fn sample_adapters(include_dingo: bool, dingo_ipv6: bool) -> Vec<AdapterInfo> {
        let mut list = vec![
            AdapterInfo {
                guid: GUID_WIFI.to_string(),
                luid: 20,
                alias: "Wi-Fi".to_string(),
                if_type: 71,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::new(192, 168, 1, 10), 24)],
                ipv6_addrs: vec![("2001:db8::10".parse().unwrap(), 64)],
            },
            AdapterInfo {
                guid: GUID_ETH.to_string(),
                luid: 30,
                alias: "Ethernet".to_string(),
                if_type: 6,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::new(10, 0, 0, 10), 24)],
                ipv6_addrs: vec![],
            },
            AdapterInfo {
                guid: GUID_DOCKER.to_string(),
                luid: 40,
                alias: "vEthernet (WSL)".to_string(),
                if_type: 6,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::new(172, 24, 0, 1), 20)],
                ipv6_addrs: vec![],
            },
            AdapterInfo {
                guid: GUID_LOOPBACK.to_string(),
                luid: 50,
                alias: "Loopback Pseudo-Interface 1".to_string(),
                if_type: IF_TYPE_SOFTWARE_LOOPBACK,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::LOCALHOST, 8)],
                ipv6_addrs: vec![(Ipv6Addr::LOCALHOST, 128)],
            },
        ];
        if include_dingo {
            list.push(AdapterInfo {
                guid: GUID_DINGO.to_string(),
                luid: 10,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: if dingo_ipv6 {
                    vec![("fe80::1".parse().unwrap(), 64), DINGO_TUN_IPV6]
                } else {
                    vec![("fe80::1".parse().unwrap(), 64)]
                },
            });
        }
        list
    }

    #[test]
    fn dns_config_parse_format_and_equivalence() {
        assert_eq!(DnsConfig::parse_registry(""), DnsConfig::Dhcp);
        assert_eq!(DnsConfig::parse_registry("  , ; \t "), DnsConfig::Dhcp);
        let v4 = DnsConfig::parse_registry("8.8.8.8, 1.1.1.1;9.9.9.9");
        assert_eq!(v4.format_nameserver(), "8.8.8.8,1.1.1.1,9.9.9.9");
        assert!(v4.is_valid());

        let v6_a = DnsConfig::parse_registry("FD6D:6577:0:0::2");
        let v6_b = DnsConfig::parse_registry("fd6d:6577::2");
        assert!(dns_configs_equivalent(&v6_a, &v6_b));
        assert!(!dns_configs_equivalent(&v6_a, &DnsConfig::Dhcp));
    }

    #[test]
    fn canonical_guid_validation() {
        assert_eq!(
            canonical_guid("11111111-2222-3333-4444-5555555555ab").as_deref(),
            Some("{11111111-2222-3333-4444-5555555555AB}")
        );
        assert_eq!(
            canonical_guid(" {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee} ").as_deref(),
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")
        );
        assert_eq!(canonical_guid("not-a-guid"), None);
        assert_eq!(canonical_guid("{11111111-2222-3333-4444-5555555555ag}"), None);
    }

    #[test]
    fn derive_tun_dns_addresses() {
        assert_eq!(
            derive_tun_dns_v4(&[(Ipv4Addr::new(172, 19, 0, 1), 30)]),
            Some(Ipv4Addr::new(172, 19, 0, 2))
        );
        assert_eq!(
            derive_tun_dns_v4(&[(Ipv4Addr::new(172, 19, 0, 2), 30)]),
            Some(Ipv4Addr::new(172, 19, 0, 1))
        );
        // Skips link-local, loopback, and /31.
        assert_eq!(
            derive_tun_dns_v4(&[
                (Ipv4Addr::new(169, 254, 1, 1), 16),
                (Ipv4Addr::LOCALHOST, 8),
                (Ipv4Addr::new(10, 0, 0, 1), 31),
                (Ipv4Addr::new(198, 18, 0, 1), 16),
            ]),
            Some(Ipv4Addr::new(198, 18, 0, 2))
        );
        assert_eq!(
            derive_tun_dns_v4(&[(Ipv4Addr::new(198, 18, 0, 1), 30)]),
            Some(Ipv4Addr::new(198, 18, 0, 2))
        );
        assert_eq!(
            derive_tun_dns_v6(&[
                ("fe80::1".parse().unwrap(), 64),
                ("fd6d:6577::1".parse().unwrap(), 64),
            ]),
            Some("fd6d:6577::2".parse().unwrap())
        );
        assert_eq!(
            derive_tun_dns_v6(&[
                ("fe80::1".parse().unwrap(), 64),
                ("fd6d:6577::1".parse().unwrap(), 126),
            ]),
            Some("fd6d:6577::2".parse().unwrap())
        );
        assert_eq!(
            derive_tun_dns_v6(&[("fe80::1".parse().unwrap(), 64)]),
            None
        );
    }

    #[test]
    fn pick_primary_default_skips_dingo_loopback_splits_and_down() {
        let mut adapters = sample_adapters(true, true);
        adapters[1].oper_up = false; // Ethernet down
        let routes = vec![
            route_v4(10, "0.0.0.0", 1, "0.0.0.0", 0),   // Dingo split
            route_v4(10, "0.0.0.0", 0, "0.0.0.0", 1),   // Dingo default
            route_v4(50, "0.0.0.0", 0, "0.0.0.0", 1),   // loopback
            route_v4(30, "0.0.0.0", 0, "10.0.0.1", 5),  // Ethernet down
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 25),
        ];
        let picked =
            pick_primary_default_adapter(&adapters, &routes, AddressFamily::Ipv4, 10, |_| 10);
        assert_eq!(picked.map(|a| a.alias.as_str()), Some("Wi-Fi"));
        assert!(is_split_default_route("128.0.0.0".parse().unwrap(), 1));
        assert!(is_split_default_route("8000::".parse().unwrap(), 1));
        assert!(!is_split_default_route("0.0.0.0".parse().unwrap(), 0));
    }

    #[test]
    fn full_lifecycle_restores_dhcp_and_static_without_touching_unrelated() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, true);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20), // Wi-Fi default (best v4)
            route_v4(30, "0.0.0.0", 0, "10.0.0.1", 50),    // Ethernet higher metric
            route_v6(20, "::", 0, "fe80::1", 20),          // Wi-Fi default v6
        ];
        // Wi-Fi: DHCP v4, static v6. Ethernet & Docker: static custom DNS (must stay untouched).
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv6),
            DnsConfig::Static {
                servers: vec!["2001:4860:4860::8888".to_string()],
            },
        );
        st.dns.insert(
            (GUID_ETH.to_string(), AddressFamily::Ipv4),
            DnsConfig::Static {
                servers: vec!["9.9.9.9".to_string()],
            },
        );
        st.dns.insert(
            (GUID_DOCKER.to_string(), AddressFamily::Ipv4),
            DnsConfig::Static {
                servers: vec!["172.24.0.2".to_string()],
            },
        );

        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1000, 42).unwrap();
        assert!(store.load().unwrap().is_some());

        // Simulate engine creating Dingo adapter + routes.
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, true);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v4(10, "128.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v6(10, "::", 1, "::", 5));
            st.routes.push(route_v6(10, "8000::", 1, "::", 5));
            st.routes.push(route_v4(10, "28.0.0.0", 8, "0.0.0.0", 5));
            // Local/auto route on Dingo must NOT be deleted on restore.
            let mut on_link = route_v4(10, "198.18.0.0", 30, "0.0.0.0", 256);
            on_link.is_local_or_auto = true;
            st.routes.push(on_link);
        }

        connected_with(&backend, &store, RecoveryPolicy::default(), 2000, 42).unwrap();

        // Check applied DNS: Dingo + Wi-Fi (primary default) only.
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("fd6d:6577::2")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("fd6d:6577::2")
        );
        // Unrelated adapters untouched.
        assert_eq!(
            backend.read_dns(GUID_ETH, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("9.9.9.9")
        );
        assert_eq!(
            backend.read_dns(GUID_DOCKER, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("172.24.0.2")
        );
        // Metric lowered on Dingo.
        assert_eq!(
            backend.read_metric(10, AddressFamily::Ipv4).unwrap(),
            InterfaceMetric {
                use_automatic: false,
                metric: 5
            }
        );

        // Restore while Dingo adapter still exists (e.g. crash/repair case).
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());

        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::Dhcp
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("2001:4860:4860::8888")
        );
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::Dhcp
        );
        assert_eq!(
            backend.read_metric(10, AddressFamily::Ipv4).unwrap().use_automatic,
            true
        );
        // All 5 Dingo manual routes removed; physical defaults + on-link route remain.
        let remaining_routes = backend.list_routes().unwrap();
        assert_eq!(remaining_routes.len(), 4);
        assert!(remaining_routes.iter().any(|r| r.interface_luid == 20 && r.prefix_len == 0));
        assert!(remaining_routes.iter().any(|r| r.interface_luid == 10 && r.is_local_or_auto));

        // Second restore is a clean no-op.
        let flushes = backend.state.borrow().flush_count;
        restore_with(&backend, &store).unwrap();
        assert_eq!(backend.state.borrow().flush_count, flushes);
    }

    #[test]
    fn ownership_guard_respects_external_dns_and_metric_changes() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // User/another VPN overrides Wi-Fi DNS to 1.1.1.1 while connected.
        backend
            .state
            .borrow_mut()
            .dns
            .insert((GUID_WIFI.to_string(), AddressFamily::Ipv4), DnsConfig::parse_registry("1.1.1.1"));
        // External tool sets Dingo metric to 99.
        backend.state.borrow_mut().metrics.insert(
            (10, AddressFamily::Ipv4),
            InterfaceMetric {
                use_automatic: false,
                metric: 99,
            },
        );

        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("1.1.1.1")
        );
        assert_eq!(
            backend.read_metric(10, AddressFamily::Ipv4).unwrap().metric,
            99
        );
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn prepare_restores_stale_journal_before_starting_new_session() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("8.8.4.4"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );

        // Simulate crash (no restore) followed by a new `prepare()`.
        prepare_with(&backend, &store, 3, 2).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("8.8.4.4")
        );
        // Re-connecting preserves the true original 8.8.4.4, not 198.18.0.2.
        connected_with(&backend, &store, RecoveryPolicy::default(), 4, 2).unwrap();
        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("8.8.4.4")
        );
    }

    #[test]
    fn crash_between_prepare_and_connected_cleans_newly_created_dingo_tun_splits() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        // Engine created Dingo TUN after `prepare()`, added split defaults, then
        // crashed before `connected()`.
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, true);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v4(10, "128.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v6(10, "::", 1, "::", 5));
            st.routes.push(route_v6(10, "8000::", 1, "::", 5));
            // Unrelated VPN split default on Ethernet must NOT be touched.
            st.routes.push(route_v4(30, "0.0.0.0", 1, "10.0.0.1", 5));
        }

        restore_with(&backend, &store).unwrap();
        let routes = backend.list_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|r| r.interface_luid != 10));
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn restore_without_journal_is_complete_noop() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, true);
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("127.0.0.1"),
        );
        st.dns.insert(
            (GUID_DINGO.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("198.18.0.2"),
        );
        st.routes = vec![
            route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5),
            route_v4(10, "128.0.0.0", 1, "0.0.0.0", 5),
            route_v4(30, "0.0.0.0", 1, "10.0.0.1", 5),
        ];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        restore_with(&backend, &store).unwrap();
        let st = backend.state.borrow();
        assert!(st.write_dns_calls.is_empty());
        assert!(st.write_metric_calls.is_empty());
        assert!(st.delete_route_calls.is_empty());
        assert_eq!(st.flush_count, 0);
        assert_eq!(st.routes.len(), 3);
        drop(st);
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("127.0.0.1")
        );
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
    }

    #[test]
    fn reload_connected_twice_preserves_original_and_updates_applied() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("8.8.8.8"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );

        // Simulate reload changing target DNS mode while keeping the fixed TUN address.
        let loopback_policy = RecoveryPolicy {
            dns_mode: DnsTargetMode::Loopback,
            include_primary_default_adapter: true,
            dingo_interface_metric: Some(5),
        };
        connected_with(&backend, &store, loopback_policy, 3, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("127.0.0.1")
        );

        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("8.8.8.8")
        );
    }

    #[test]
    fn partial_restore_failure_retains_remaining_records_and_retries() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5),
        ];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("1.1.1.1"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        backend.state.borrow_mut().fail_write_dns = Some((GUID_WIFI.to_string(), AddressFamily::Ipv4));
        let err = restore_with(&backend, &store).unwrap_err();
        assert!(err.contains("Wi-Fi"));
        let remaining = store.load().unwrap().unwrap();
        assert_eq!(remaining.dns_records.len(), 1);
        assert_eq!(remaining.dns_records[0].interface_guid, GUID_WIFI);
        // Dingo DNS record and route were already restored and dropped.
        assert!(remaining.route_records.is_empty());

        // Retry succeeds and clears journal.
        backend.state.borrow_mut().fail_write_dns = None;
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("1.1.1.1")
        );
    }

    #[test]
    fn dingo_only_policy_and_loopback_mode_work() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, true);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        let policy = RecoveryPolicy {
            dns_mode: DnsTargetMode::Loopback,
            include_primary_default_adapter: false,
            dingo_interface_metric: None,
        };
        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, policy, 2, 1).unwrap();

        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("127.0.0.1")
        );
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("::1")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::Dhcp
        );
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn reload_ipv6_toggle_releases_and_reapplies_ipv6_dns() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, true);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v6(20, "::", 0, "fe80::1", 20),
        ];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("8.8.8.8"),
        );
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv6),
            DnsConfig::parse_registry("2001:4860:4860::8888"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("fd6d:6577::2")
        );

        // Flip IPv6 off on reload: Wi-Fi IPv6 DNS must immediately restore while IPv4 stays.
        backend
            .state
            .borrow_mut()
            .adapters
            .iter_mut()
            .find(|a| a.is_dingo_tun())
            .unwrap()
            .ipv6_addrs = vec![("fe80::1".parse().unwrap(), 64)];
        connected_with(&backend, &store, RecoveryPolicy::default(), 3, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("2001:4860:4860::8888")
        );
        assert!(
            store
                .load()
                .unwrap()
                .unwrap()
                .dns_records
                .iter()
                .all(|r| r.family == AddressFamily::Ipv4)
        );
        assert!(
            backend
                .read_metric(10, AddressFamily::Ipv6)
                .unwrap()
                .use_automatic
        );

        // Flip IPv6 back on.
        backend
            .state
            .borrow_mut()
            .adapters
            .iter_mut()
            .find(|a| a.is_dingo_tun())
            .unwrap()
            .ipv6_addrs = vec![("fd6d:6577::1".parse().unwrap(), 126)];
        connected_with(&backend, &store, RecoveryPolicy::default(), 4, 1).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("fd6d:6577::2")
        );

        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("8.8.8.8")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::parse_registry("2001:4860:4860::8888")
        );
    }

    #[test]
    fn connected_write_failure_drops_uncommitted_record_only() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.fail_write_dns = Some((GUID_WIFI.to_string(), AddressFamily::Ipv4));
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        let err = connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap_err();
        assert!(err.contains("Wi-Fi"));

        // Dingo DNS succeeded and remains journaled; Wi-Fi failed without changing OS so it was dropped.
        let journal = store.load().unwrap().unwrap();
        assert_eq!(journal.dns_records.len(), 1);
        assert_eq!(journal.dns_records[0].interface_guid, GUID_DINGO);

        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::Dhcp
        );
    }

    #[test]
    fn preexisting_matching_dns_is_not_claimed_or_reverted() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.dns.insert(
            (GUID_DINGO.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("198.18.0.2"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        let journal = store.load().unwrap().unwrap();
        assert!(
            journal
                .dns_records
                .iter()
                .all(|r| r.interface_guid != GUID_DINGO)
        );
        restore_with(&backend, &store).unwrap();
        assert_eq!(
            backend.read_dns(GUID_DINGO, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("198.18.0.2")
        );
    }

    #[test]
    fn file_journal_store_roundtrip_and_validation() {
        let dir = temp_test_dir();
        let store = FileJournalStore::new(&dir);
        assert!(store.load().unwrap().is_none());

        let mut j = Journal::new(1234, 99);
        j.route_records.push(RouteRecord {
            interface_guid: GUID_DINGO.to_string(),
            interface_luid: 10,
            destination: "0.0.0.0".to_string(),
            prefix_len: 1,
            next_hop: "0.0.0.0".to_string(),
        });
        store.save(&j).unwrap();
        assert_eq!(store.load().unwrap(), Some(j));

        // Legacy RouteRecord missing `interface_guid` is rejected.
        let unbound_route = r#"{"version":1,"owner":"dingo","created_at_ms":0,"updated_at_ms":0,"session_pid":1,"dingo_adapter":null,"route_records":[{"interface_luid":10,"destination":"0.0.0.0","prefix_len":1,"next_hop":"0.0.0.0"}]}"#;
        std::fs::write(dir.join(JOURNAL_FILE_NAME), unbound_route).unwrap();
        assert!(store.load().is_err());

        // Corrupt JSON is rejected.
        std::fs::write(dir.join(JOURNAL_FILE_NAME), b"{not valid json").unwrap();
        assert!(store.load().is_err());

        // Wrong owner is rejected.
        let foreign = r#"{"version":1,"owner":"other","created_at_ms":0,"updated_at_ms":0,"session_pid":1,"dingo_adapter":null}"#;
        std::fs::write(dir.join(JOURNAL_FILE_NAME), foreign).unwrap();
        assert!(store.load().is_err());

        // Wrong version is rejected.
        let future = r#"{"version":99,"owner":"dingo","created_at_ms":0,"updated_at_ms":0,"session_pid":1,"dingo_adapter":null}"#;
        std::fs::write(dir.join(JOURNAL_FILE_NAME), future).unwrap();
        assert!(store.load().is_err());

        // Oversized journal is rejected.
        let big = vec![b' '; (MAX_JOURNAL_BYTES as usize) + 1];
        std::fs::write(dir.join(JOURNAL_FILE_NAME), &big).unwrap();
        assert!(store.load().is_err());

        store.remove().unwrap();
        assert!(store.load().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_does_not_delete_baseline_routes_and_restore_preserves_them() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.adapters.push(AdapterInfo {
            guid: GUID_OTHER.to_string(),
            luid: 99,
            alias: "Dingo".to_string(),
            if_type: 6, // Ethernet renamed "Dingo"
            oper_up: true,
            ipv4_addrs: vec![(Ipv4Addr::new(10, 20, 0, 1), 24)],
            ipv6_addrs: vec![],
        });
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5),
            route_v4(10, "10.99.0.0", 16, "0.0.0.0", 5),
            route_v4(99, "0.0.0.0", 1, "10.20.0.254", 5),
        ];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        assert!(backend.state.borrow().delete_route_calls.is_empty());
        assert!(backend.state.borrow().write_dns_calls.is_empty());
        assert!(backend.state.borrow().write_metric_calls.is_empty());
        assert_eq!(backend.list_routes().unwrap().len(), 4);

        // Add one new route on Dingo TUN, connect, and restore: only the new route is removed.
        backend
            .state
            .borrow_mut()
            .routes
            .push(route_v4(10, "128.0.0.0", 1, "0.0.0.0", 5));
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        restore_with(&backend, &store).unwrap();

        let routes = backend.list_routes().unwrap();
        assert_eq!(routes.len(), 4);
        assert!(routes.iter().any(|r| r.interface_luid == 10 && r.destination == "0.0.0.0".parse::<IpAddr>().unwrap() && r.prefix_len == 1));
        assert!(routes.iter().any(|r| r.interface_luid == 10 && r.destination == "10.99.0.0".parse::<IpAddr>().unwrap()));
        assert!(routes.iter().any(|r| r.interface_luid == 99 && r.prefix_len == 1));
    }

    #[test]
    fn crash_window_ignores_preexisting_or_non_dingo_same_name_adapters() {
        let mut st = MockState::default();
        // Pre-existing Dingo TUN (must NOT be swept in crash window since it was
        // already present before `prepare()`).
        st.adapters = sample_adapters(true, false);
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        backend
            .state
            .borrow_mut()
            .routes
            .push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
        restore_with(&backend, &store).unwrap();
        assert!(backend.state.borrow().delete_route_calls.is_empty());
        assert_eq!(backend.list_routes().unwrap().len(), 1);

        // Newly created same-name adapters with wrong if_type or wrong IPv4/IPv6.
        let impostors = vec![
            AdapterInfo {
                guid: GUID_OTHER.to_string(),
                luid: 11,
                alias: "Dingo".to_string(),
                if_type: 6, // Ethernet, not Wintun
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: vec![],
            },
            AdapterInfo {
                guid: GUID_OTHER.to_string(),
                luid: 12,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::new(10, 0, 0, 1), 24)], // wrong IPv4
                ipv6_addrs: vec![],
            },
            AdapterInfo {
                guid: GUID_OTHER.to_string(),
                luid: 13,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: vec![("2001:db8::1".parse().unwrap(), 64)], // foreign IPv6
            },
        ];
        for impostor in impostors {
            let luid = impostor.luid;
            let mut st = MockState::default();
            st.adapters = sample_adapters(false, false);
            let backend = MockBackend::new(st);
            let store = MemStore::default();
            prepare_with(&backend, &store, 1, 1).unwrap();
            {
                let mut st = backend.state.borrow_mut();
                st.adapters.push(impostor);
                st.routes.push(route_v4(luid, "0.0.0.0", 1, "0.0.0.0", 5));
            }
            restore_with(&backend, &store).unwrap();
            assert!(
                backend.state.borrow().delete_route_calls.is_empty(),
                "impostor luid {luid} should not be swept"
            );
        }
    }

    #[test]
    fn restore_verifies_guid_luid_binding_against_reuse() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("8.8.8.8"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, false);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v4(10, "28.0.0.0", 8, "0.0.0.0", 5));
        }
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Replace Dingo (GUID_DINGO, luid 10) with a different adapter reusing luid 10
        // (even one that also looks like a Dingo Wintun TUN!), and shift Wi-Fi's luid.
        {
            let mut st = backend.state.borrow_mut();
            st.adapters.retain(|a| a.guid != GUID_DINGO);
            st.adapters.push(AdapterInfo {
                guid: GUID_OTHER.to_string(),
                luid: 10,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: vec![],
            });
            st.adapters
                .iter_mut()
                .find(|a| a.guid == GUID_WIFI)
                .unwrap()
                .luid = 22;
            st.write_dns_calls.clear();
            st.write_metric_calls.clear();
            st.delete_route_calls.clear();
        }

        restore_with(&backend, &store).unwrap();
        let st = backend.state.borrow();
        assert!(st.write_dns_calls.is_empty());
        assert!(st.write_metric_calls.is_empty());
        assert!(st.delete_route_calls.is_empty());
        assert_eq!(st.routes.len(), 3);
    }

    #[test]
    fn restore_matches_lowercase_guids_in_journal() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(false, false);
            st.adapters.push(AdapterInfo {
                guid: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
                luid: 10,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: vec![],
            });
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
        }
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Lowercase all GUIDs inside the persisted journal.
        let mut j = store.load().unwrap().unwrap();
        j.dingo_adapter.as_mut().unwrap().guid = j.dingo_adapter.as_ref().unwrap().guid.to_ascii_lowercase();
        for r in &mut j.dns_records {
            r.interface_guid = r.interface_guid.to_ascii_lowercase();
        }
        for r in &mut j.metric_records {
            r.interface_guid = r.interface_guid.to_ascii_lowercase();
        }
        for r in &mut j.route_records {
            r.interface_guid = r.interface_guid.to_ascii_lowercase();
        }
        store.save(&j).unwrap();

        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert_eq!(backend.list_routes().unwrap().len(), 1);
    }

    #[test]
    fn connected_rejects_same_name_non_tun_or_wrong_address_adapter() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.adapters.push(AdapterInfo {
            guid: GUID_OTHER.to_string(),
            luid: 10,
            alias: "Dingo".to_string(),
            if_type: 6,
            oper_up: true,
            ipv4_addrs: vec![(Ipv4Addr::new(192, 168, 50, 1), 24)],
            ipv6_addrs: vec![],
        });
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        let err = connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap_err();
        assert!(err.contains("not found"));
        assert!(backend.state.borrow().write_dns_calls.is_empty());
        assert!(backend.state.borrow().write_metric_calls.is_empty());
    }

    #[test]
    fn luid_reused_by_new_dingo_tun_does_not_inherit_old_baseline() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        // Old GUID_DINGO (luid 10) is replaced by GUID_DINGO_NEW reusing luid 10.
        backend
            .state
            .borrow_mut()
            .adapters
            .iter_mut()
            .find(|a| a.guid == GUID_DINGO)
            .unwrap()
            .guid = GUID_DINGO_NEW.to_string();

        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        restore_with(&backend, &store).unwrap();
        assert!(backend.list_routes().unwrap().is_empty());
    }

    #[test]
    fn reload_metric_release_checks_guid_luid_binding() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Replace GUID_DINGO (luid 10) with an unrelated adapter reusing luid 10,
        // and spin up the new Dingo TUN on GUID_DINGO_NEW (luid 15).
        {
            let mut st = backend.state.borrow_mut();
            st.adapters.retain(|a| a.guid != GUID_DINGO);
            st.adapters.push(AdapterInfo {
                guid: GUID_OTHER.to_string(),
                luid: 10,
                alias: "OtherVPN".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![(Ipv4Addr::new(10, 8, 0, 1), 24)],
                ipv6_addrs: vec![],
            });
            st.adapters.push(AdapterInfo {
                guid: GUID_DINGO_NEW.to_string(),
                luid: 15,
                alias: "Dingo".to_string(),
                if_type: IF_TYPE_PROP_VIRTUAL,
                oper_up: true,
                ipv4_addrs: vec![DINGO_TUN_IPV4],
                ipv6_addrs: vec![],
            });
            st.write_metric_calls.clear();
        }

        connected_with(&backend, &store, RecoveryPolicy::default(), 3, 1).unwrap();
        // LUID 10 (now GUID_OTHER) must NOT have its metric modified.
        assert!(
            backend
                .state
                .borrow()
                .write_metric_calls
                .iter()
                .all(|(luid, _, _)| *luid != 10)
        );
    }

    #[test]
    fn restore_handles_persistent_ghost_dingo_missing_ipv4_interface_row_1168() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, false);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5),
        ];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("8.8.8.8"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Simulate persistent Windows PnP non-present Wintun ghost (registered=1,
        // present=0): `GetAdaptersAddresses` STILL returns `(GUID_DINGO, 10)` on
        // every call, routes are already gone, and `GetIpInterfaceEntry(10, IPv4)`
        // persistently fails with 1168 (`ERROR_NOT_FOUND`).
        {
            let mut st = backend.state.borrow_mut();
            st.adapters
                .iter_mut()
                .find(|a| a.guid == GUID_DINGO)
                .unwrap()
                .oper_up = false;
            st.adapters
                .iter_mut()
                .find(|a| a.guid == GUID_DINGO)
                .unwrap()
                .ipv4_addrs
                .clear();
            st.routes.retain(|r| r.interface_luid != 10);
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv4));
        }

        // First test full disconnect / startup recovery with Wi-Fi DNS + Dingo ghost.
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("8.8.8.8")
        );

        // Also test the exact `--repair` residual journal case (DNS=0, metric=1, route=0
        // with matching `dingo_adapter` GUID/LUID) against the same persistent ghost.
        let mut residual = Journal::new(10, 2);
        residual.dingo_adapter = Some(crate::model::AdapterRef {
            guid: GUID_DINGO.to_string(),
            luid: 10,
            alias: "Dingo".to_string(),
        });
        residual.metric_records.push(crate::model::MetricRecord {
            interface_guid: GUID_DINGO.to_string(),
            interface_luid: 10,
            alias: "Dingo".to_string(),
            family: AddressFamily::Ipv4,
            original_automatic: true,
            original_metric: 25,
            applied_metric: 5,
        });
        store.save(&residual).unwrap();

        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn restore_handles_bound_dingo_dns_metric_route_not_found_races_when_confirmed_gone() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, true);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v6(20, "::", 0, "fe80::1", 20),
        ];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("1.1.1.1"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, true);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v6(10, "::", 1, "::", 5));
        }
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        assert_eq!(store.load().unwrap().unwrap().route_records.len(), 2);

        // Simulate async Wintun teardown after `list_adapters()` snapshot:
        // - Dingo IPv4 DNS write hits `NotFound` (1168)
        // - Dingo IPv6 DNS read hits `NotFound` (1018)
        // - Dingo IPv4 metric write hits `NotFound` (1168) after read succeeded
        // - Dingo IPv6 metric read hits `NotFound` (1168)
        // - Dingo IPv4/IPv6 route delete hits `NotFound` (1168)
        // Native per-family check confirms both families on Dingo are gone.
        {
            let mut st = backend.state.borrow_mut();
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv4));
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv6));
            st.fail_write_dns_err.insert(
                (GUID_DINGO.to_string(), AddressFamily::Ipv4),
                BackendError::NotFound("SetInterfaceDnsSettings failed: 1168".to_string()),
            );
            st.fail_read_dns.insert(
                (GUID_DINGO.to_string(), AddressFamily::Ipv6),
                BackendError::NotFound("RegQueryValueExW failed: 1018".to_string()),
            );
            st.fail_write_metric.insert(
                (10, AddressFamily::Ipv4),
                BackendError::NotFound("SetIpInterfaceEntry(luid=10) failed: 1168".to_string()),
            );
            st.fail_read_metric.insert(
                (10, AddressFamily::Ipv6),
                BackendError::NotFound("GetIpInterfaceEntry(luid=10) failed: 1168".to_string()),
            );
            st.fail_delete_route.insert(
                "0.0.0.0".to_string(),
                BackendError::NotFound("DeleteIpForwardEntry2 failed: 1168".to_string()),
            );
            st.fail_delete_route.insert(
                "::".to_string(),
                BackendError::NotFound("DeleteIpForwardEntry2 failed: 1168".to_string()),
            );
        }

        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("1.1.1.1")
        );
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv6).unwrap(),
            DnsConfig::Dhcp
        );
    }

    #[test]
    fn restore_per_family_check_keeps_live_ipv4_when_only_ipv6_is_gone() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, true);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Only IPv6 interface row is missing on Dingo; IPv4 interface row is STILL live,
        // yet `read_metric(10, IPv4)` returns a spurious `NotFound`.
        {
            let mut st = backend.state.borrow_mut();
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv6));
            st.fail_read_metric.insert(
                (10, AddressFamily::Ipv4),
                BackendError::NotFound("transient 1168 while IPv4 still exists".to_string()),
            );
        }

        let err = restore_with(&backend, &store).unwrap_err();
        assert!(err.contains("IPv4 metric"));
        let remaining = store.load().unwrap().unwrap();
        // IPv6 metric was confirmed gone and dropped; live IPv4 metric is retained for retry.
        assert_eq!(remaining.metric_records.len(), 1);
        assert_eq!(remaining.metric_records[0].family, AddressFamily::Ipv4);

        // Retry succeeds once IPv4 read works again.
        backend
            .state
            .borrow_mut()
            .fail_read_metric
            .remove(&(10, AddressFamily::Ipv4));
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert!(
            backend
                .read_metric(10, AddressFamily::Ipv4)
                .unwrap()
                .use_automatic
        );
    }

    #[test]
    fn restore_never_swallows_non_not_found_on_dingo_or_not_found_on_non_dingo() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        st.dns.insert(
            (GUID_WIFI.to_string(), AddressFamily::Ipv4),
            DnsConfig::parse_registry("9.9.9.9"),
        );
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, false);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
        }
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        {
            let mut st = backend.state.borrow_mut();
            // Even if both interfaces report missing IP rows:
            // 1. Wi-Fi (not bound Dingo adapter) returning NotFound MUST fail & stay retryable.
            // 2. Dingo metric returning Other (e.g. ERROR_ACCESS_DENIED=5) MUST fail & stay retryable.
            // 3. Dingo route returning Other MUST fail & stay retryable.
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv4));
            st.missing_ip_interfaces.insert((20, AddressFamily::Ipv4));
            st.fail_write_dns_err.insert(
                (GUID_WIFI.to_string(), AddressFamily::Ipv4),
                BackendError::NotFound("SetInterfaceDnsSettings(Wi-Fi) failed: 1168".to_string()),
            );
            st.fail_read_metric.insert(
                (10, AddressFamily::Ipv4),
                BackendError::Other("GetIpInterfaceEntry(luid=10) failed: 5".to_string()),
            );
            st.fail_delete_route.insert(
                "0.0.0.0".to_string(),
                BackendError::Other("DeleteIpForwardEntry2 failed: 5".to_string()),
            );
        }

        let err = restore_with(&backend, &store).unwrap_err();
        assert!(err.contains("Wi-Fi"));
        assert!(err.contains("failed: 5"));
        let remaining = store.load().unwrap().unwrap();
        assert_eq!(remaining.dns_records.len(), 1);
        assert_eq!(remaining.dns_records[0].interface_guid, GUID_WIFI);
        assert_eq!(remaining.metric_records.len(), 1);
        assert_eq!(remaining.metric_records[0].interface_guid, GUID_DINGO);
        assert_eq!(remaining.route_records.len(), 1);

        // Clearing injected failures allows retry to complete cleanly.
        {
            let mut st = backend.state.borrow_mut();
            st.missing_ip_interfaces.remove(&(20, AddressFamily::Ipv4));
            st.fail_write_dns_err.clear();
            st.fail_read_metric.clear();
            st.fail_delete_route.clear();
        }
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
        assert_eq!(
            backend.read_dns(GUID_WIFI, AddressFamily::Ipv4).unwrap(),
            DnsConfig::parse_registry("9.9.9.9")
        );
    }

    #[test]
    fn reload_releases_stale_dingo_ipv6_metric_when_ipv6_interface_gone_1168() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(true, true);
        st.routes = vec![
            route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20),
            route_v6(20, "::", 0, "fe80::1", 20),
        ];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();
        assert_eq!(store.load().unwrap().unwrap().metric_records.len(), 2);

        // Reload disables IPv6 on Dingo and its IPv6 interface row is already gone (1168).
        {
            let mut st = backend.state.borrow_mut();
            st.adapters
                .iter_mut()
                .find(|a| a.is_dingo_tun())
                .unwrap()
                .ipv6_addrs = vec![("fe80::1".parse().unwrap(), 64)];
            st.missing_ip_interfaces.insert((10, AddressFamily::Ipv6));
        }

        connected_with(&backend, &store, RecoveryPolicy::default(), 3, 1).unwrap();
        let journal = store.load().unwrap().unwrap();
        assert_eq!(journal.metric_records.len(), 1);
        assert_eq!(journal.metric_records[0].family, AddressFamily::Ipv4);
    }

    #[test]
    fn restore_route_not_found_requires_confirmed_disappearance() {
        let mut st = MockState::default();
        st.adapters = sample_adapters(false, false);
        st.routes = vec![route_v4(20, "0.0.0.0", 0, "192.168.1.1", 20)];
        let backend = MockBackend::new(st);
        let store = MemStore::default();

        prepare_with(&backend, &store, 1, 1).unwrap();
        {
            let mut st = backend.state.borrow_mut();
            st.adapters = sample_adapters(true, false);
            st.routes.push(route_v4(10, "0.0.0.0", 1, "0.0.0.0", 5));
            st.routes.push(route_v4(10, "128.0.0.0", 1, "0.0.0.0", 5));
        }
        connected_with(&backend, &store, RecoveryPolicy::default(), 2, 1).unwrap();

        // Dingo interface is STILL live:
        // - `0.0.0.0/1` disappears asynchronously right as `delete_route` returns NotFound -> OK.
        // - `128.0.0.0/1` returns NotFound while STILL present in `list_routes()` -> MUST fail.
        {
            let mut st = backend.state.borrow_mut();
            st.vanish_route_on_delete.insert("0.0.0.0".to_string());
            st.fail_delete_route.insert(
                "0.0.0.0".to_string(),
                BackendError::NotFound("DeleteIpForwardEntry2 failed: 1168".to_string()),
            );
            st.fail_delete_route.insert(
                "128.0.0.0".to_string(),
                BackendError::NotFound("DeleteIpForwardEntry2 failed: 1168".to_string()),
            );
        }

        let err = restore_with(&backend, &store).unwrap_err();
        assert!(err.contains("128.0.0.0/1"));
        let remaining = store.load().unwrap().unwrap();
        assert_eq!(remaining.route_records.len(), 1);
        assert_eq!(remaining.route_records[0].destination, "128.0.0.0");

        // Once the remaining route actually disappears or deletes cleanly, retry finishes.
        backend.state.borrow_mut().fail_delete_route.clear();
        restore_with(&backend, &store).unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn file_journal_store_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_test_dir();
        let outside = dir.with_extension("outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&outside, b"{}").unwrap();
        symlink(&outside, dir.join(JOURNAL_FILE_NAME)).unwrap();

        let store = FileJournalStore::new(&dir);
        assert!(store.load().is_err());
        assert!(store.save(&Journal::new(1, 1)).is_err());
        assert!(store.remove().is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside);
    }
}
