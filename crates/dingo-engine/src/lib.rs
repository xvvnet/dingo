//! Platform-independent Dingo engine core shared by the Windows Wintun engine
//! and the Android `VpnService` fd engine.
//!
//! What lives here (identical on every host):
//! - [`config`]: the restricted allowlist that turns untrusted signed YAML into
//!   a `meow-rs` `RawConfig` (no listeners, no files, no host DNS changes),
//! - [`EngineCore`]: `meow-rs` tunnel + DNS + rule providers + health checks,
//!   hot reload that preserves the live Fake-IP pool, truthful telemetry,
//! - [`netstack`]: the lwIP TCP/UDP relay and in-TUN DNS hijack over any
//!   [`netstack::PacketDevice`],
//! - [`probe`]: fixed connectivity diagnostics, shared with the Apple engine,
//! - [`android`] (unix only): the Android TUN fd data channel.
//!
//! Security invariants (hold for every host):
//! - YAML is an untrusted privileged boundary (`config.rs`); error messages
//!   never echo YAML contents, passwords, tokens or secrets.
//! - No host listener is ever bound; DNS is answered in-TUN
//!   (`dns_hijack`), never through a host port or an OS DNS mutation.
//! - Outbound sockets must leave through the physical network (Windows:
//!   `IP_UNICAST_IF`; Android: `VpnService.protect`) *before* the first dial.

pub mod config;
pub mod dns_hijack;
pub mod netstack;
#[path = "../../../engine/probe.rs"]
pub mod probe;
pub mod resource;
pub mod routing;
pub mod stats;

#[cfg(unix)]
pub mod android;

#[cfg(test)]
mod detail_tests;
#[cfg(test)]
mod probe_tests;
#[cfg(any(test, feature = "host-test"))]
pub mod test_util;

#[cfg(unix)]
pub use android::AndroidEngine;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use meow_common::TunnelMode;
use meow_config::rule_provider::RuleProvider;
use meow_config::rule_provider_refresh::RefreshSupervisor;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use tracing::info;

use crate::config::{SanitizedConfig, sanitize_error_message};
use crate::stats::TelemetryHub;

/// Disable meow's external-plugin execution (SIP003 `plugin:` commands and
/// friends) process-wide. Hosts call this before anything parses config;
/// `EngineCore::build_and_start` also re-asserts it.
pub fn disable_external_plugins() {
    meow_config::set_external_plugins_allowed(false);
}

/// Process-global guard enforcing at most one running engine instance (lwIP's
/// C PCB tables and meow's outbound/host-resolver hooks are process-wide).
static ENGINE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// RAII ownership of the process-wide engine slot.
#[derive(Debug)]
pub struct ActiveEngineGuard(());

impl ActiveEngineGuard {
    /// Claim the engine slot, or fail when another engine is running.
    pub fn acquire() -> Result<Self, String> {
        ENGINE_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self(()))
            .map_err(|_| "engine is already running in this process".to_string())
    }
}

impl Drop for ActiveEngineGuard {
    fn drop(&mut self) {
        ENGINE_ACTIVE.store(false, Ordering::Release);
    }
}

/// Core `meow-rs` tunnel, DNS resolver, rule-provider supervisor, and telemetry
/// state. Platform-independent so the entire config -> tunnel -> DNS -> reload
/// -> stats pipeline is tested end-to-end on any host without opening a TUN
/// device; hosts add only their packet device and outbound-socket policy.
pub struct EngineCore {
    pub tunnel: Tunnel,
    pub telemetry: Arc<TelemetryHub>,
    rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
    rule_provider_refresh: Arc<RefreshSupervisor>,
    provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    /// The runtime this core was built on. meow's rule-provider supervisor
    /// asserts a Tokio context, and hosts stop the engine from plain (non-async)
    /// threads, so shutdown re-enters it explicitly.
    runtime: tokio::runtime::Handle,
    pub ipv6: bool,
}

impl EngineCore {
    /// Build the meow configuration from a sanitized document and start the
    /// tunnel. The host must already have made outbound sockets bypass the TUN
    /// (interface binding / `protect`) and set the meow home directory.
    pub async fn build_and_start(
        sanitized: SanitizedConfig,
        diagnostics: bool,
    ) -> Result<Self, String> {
        disable_external_plugins();

        // Pass `cache_dir = None` so untrusted HTTP rule-providers stay strictly
        // in-memory and never create/read config-controlled disk paths.
        let cfg = resource::explain(meow_config::build_config(sanitized.raw.clone(), None).await)
            .map_err(|e| format!("failed to build meow configuration: {e}"))?;

        // Always route proxy-server hostname resolution through meow-dns over
        // our physical-interface-bound sockets so upstreams never loop via OS DNS.
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&cfg.dns.resolver),
                cfg.dns.proxy_resolver.clone(),
            ),
        ));

        let tunnel = Tunnel::new_with_slot(Arc::clone(&cfg.dns.resolver_slot));
        // `profile.store-selected` is never set by the allowlist, so this is an
        // unpersisted backing; installing it keeps every rebuild lane on the
        // same owner as upstream's own startup does.
        tunnel.set_selection_backing(Arc::clone(&cfg.selection));
        tunnel.set_dialer_registry(cfg.provider_dialer_registry.clone());
        tunnel.set_dns_outbound_cell(Arc::clone(&cfg.provider_dns_cell));
        tunnel.set_mode(cfg.general.mode);
        // Always populate bounded `recently_closed` + ConnNotes for truthful
        // local flow statistics independent of opt-in diagnostics.
        tunnel.set_connection_notes(true);
        tunnel.set_tcp_idle_timeout(cfg.general.tcp_idle_timeout);
        tunnel.update_routing(cfg.proxies, cfg.rules, cfg.sub_rules, cfg.dialer_registry);

        // Weak-gated background task (UDP NAT sweeper): exits automatically
        // once this engine stops.
        tunnel.spawn_background_tasks();
        {
            let weak_stats = Arc::downgrade(tunnel.statistics());
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let Some(stats) = weak_stats.upgrade() else {
                        break;
                    };
                    stats.sample_traffic();
                }
            });
        }

        let telemetry = TelemetryHub::new();
        telemetry.attach_and_spawn_sampler(&tunnel, diagnostics);

        let rule_providers = Arc::new(RwLock::new(cfg.rule_providers));
        let rule_provider_refresh = Arc::new(RefreshSupervisor::default());
        rule_provider_refresh.reconcile(&rule_providers);

        let health_specs = meow_config::extract_health_check_specs(
            cfg.raw.proxy_groups.as_deref().unwrap_or(&[]),
        );
        tunnel.reconcile_health_checks(&health_specs);

        Ok(Self {
            tunnel,
            telemetry,
            rule_providers,
            rule_provider_refresh,
            provider_dialer_registry: cfg.provider_dialer_registry,
            runtime: tokio::runtime::Handle::current(),
            ipv6: sanitized.ipv6,
        })
    }

    /// Hot-reload routing, proxies, rule-providers, health checks, and DNS
    /// (preserving the live Fake-IP pool whenever `fake-ip-range` is unchanged).
    /// Any parse/build error leaves the running tunnel completely untouched.
    pub async fn reload(
        &mut self,
        sanitized: SanitizedConfig,
        diagnostics: bool,
    ) -> Result<(), String> {
        let mode: TunnelMode = sanitized
            .raw
            .mode
            .as_deref()
            .unwrap_or("rule")
            .parse()
            .map_err(|_| "invalid tunnel mode".to_string())?;
        let tcp_idle_timeout = meow_config::resolve_tcp_idle_timeout(&sanitized.raw)
            .map_err(|e| format!("invalid tcp-idle-timeout: {}", sanitize_error_message(&e.to_string())))?;

        let raw_for_rebuild = sanitized.raw.clone();
        let resolver_slot = self.tunnel.resolver_slot();
        let provider_dialer_registry = self.provider_dialer_registry.clone();

        let selection = self.tunnel.selection_backing();
        let dns_cell = self.tunnel.dns_outbound_cell();

        let rebuilt = tokio::task::spawn_blocking(move || {
            let empty_proxy_providers = HashMap::new();
            resource::explain(meow_config::rebuild_from_raw_runtime(
                &raw_for_rebuild,
                Some(&resolver_slot),
                &empty_proxy_providers,
                None,
                &provider_dialer_registry,
                &selection,
                &dns_cell,
            ))
        })
        .await
        .map_err(|e| format!("reload rebuild task panicked: {e}"))?
        .map_err(|e| format!("failed to rebuild routing config: {e}"))?;

        let prior_resolver = self.tunnel.resolver();
        let new_dns = meow_config::parse_dns_from_raw(
            &sanitized.raw,
            None,
            &rebuilt.proxies,
            Some(&rebuilt.rule_providers),
            Some(&rebuilt.prefetched_payloads),
            Some(prior_resolver.as_ref()),
            Some(&rebuilt.dialer_registry),
        )
        .await
        .map_err(|e| format!("failed to rebuild DNS resolver: {}", sanitize_error_message(&e.to_string())))?;

        // Commit point: every fallible step succeeded; apply atomically.
        self.tunnel.set_resolver(Arc::clone(&new_dns.resolver), true);
        // Keep `type: dns` leaves bound to the live slot, like upstream's
        // `install_resolver_everywhere`.
        *self.tunnel.dns_outbound_cell().write() = Some(self.tunnel.resolver_slot());
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&new_dns.resolver),
                new_dns.proxy_resolver.clone(),
            ),
        ));
        self.tunnel.set_mode(mode);
        self.tunnel.set_connection_notes(true);
        self.tunnel.set_tcp_idle_timeout(tcp_idle_timeout);
        self.tunnel.update_routing(
            rebuilt.proxies,
            rebuilt.rules,
            rebuilt.sub_rules,
            rebuilt.dialer_registry,
        );
        self.rule_provider_refresh
            .commit_registry(&self.rule_providers, rebuilt.rule_providers);

        let health_specs = meow_config::extract_health_check_specs(
            sanitized.raw.proxy_groups.as_deref().unwrap_or(&[]),
        );
        self.tunnel.reconcile_health_checks(&health_specs);

        self.ipv6 = sanitized.ipv6;
        self.telemetry
            .set_diagnostics_enabled(diagnostics, &self.tunnel);

        info!("dingo-engine configuration reloaded (ipv6={})", self.ipv6);
        Ok(())
    }

    /// What [`probe`] needs, so a host can release its engine lock before it runs one.
    pub fn probe_handle(&self) -> Option<probe::ProbeHandle> {
        probe::ProbeHandle::new(self.runtime.clone(), || Some(self.tunnel.clone()))
    }

    /// Cancel probes, health checks, rule-provider refreshes, tracked flows and UDP
    /// sessions. Safe to call from any thread, inside or outside the runtime.
    pub fn begin_shutdown(&self) {
        let _enter = self.runtime.enter();
        probe::cancel();
        self.tunnel.reconcile_health_checks(&[]);
        self.rule_provider_refresh
            .commit_registry(&self.rule_providers, HashMap::new());
        self.tunnel.statistics().close_all_connections();
        let _ = self.tunnel.close_all_udp_sessions();
        self.telemetry.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::sanitize_dingo_yaml;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    const TEST_YAML_V1: &str = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
    - 223.5.5.5
proxies:
  - name: p1
    type: direct
  - name: entry-a
    type: anytls
    server: entry-a.example.com
    port: 443
    password: "secret-password-v1"
    sni: entry-a.example.com
    udp: true
  - name: entry-b
    type: hysteria2
    server: entry-b.example.com
    port: 8443
    password: "secret-hy2-password"
    sni: entry-b.example.com
    udp: true
  - name: exit-s5
    type: socks5
    server: exit.example.com
    port: 1080
    username: "u1"
    password: "p1"
    udp: true
    dialer-proxy: entry
proxy-groups:
  - name: entry
    type: fallback
    proxies:
      - entry-a
      - entry-b
    url: "https://probe.example.com/generate_204"
    interval: 60
    lazy: false
rule-providers:
  inline-domains:
    type: inline
    behavior: domain
    payload:
      - "+.allowed.example"
rules:
  - RULE-SET,inline-domains,p1
  - DOMAIN,blocked.example,REJECT
  - MATCH,p1
"#;

    const TEST_YAML_V2: &str = r#"
mode: rule
ipv6: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 1.1.1.1
proxies:
  - name: p2
    type: direct
rules:
  - DOMAIN,blocked.example,REJECT
  - MATCH,p2
"#;

    use crate::test_util::ENGINE_TEST_LOCK;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_meow_core_builds_answers_fakeip_reloads_and_reports_contract_status() {
        let _guard = ENGINE_TEST_LOCK.lock().await;
        let s1 = sanitize_dingo_yaml(TEST_YAML_V1).expect("sanitize v1");
        let mut core = EngineCore::build_and_start(s1, false)
            .await
            .expect("build_and_start v1");

        // Synthesize a Fake-IP via real meow-dns server pipeline.
        let mut q = Message::new(0x4242, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(
            Name::from_str("hello.allowed.example.").unwrap(),
            RecordType::A,
        ));
        let wire_q = q.to_vec().unwrap();
        let resp_bytes =
            meow_dns::DnsServer::handle_query(&wire_q, &core.tunnel.resolver())
                .await
                .expect("DNS answer");
        let resp = Message::from_vec(&resp_bytes).unwrap();
        let fake_ip = match &resp.answers[0].data {
            RData::A(ip) => IpAddr::V4(Ipv4Addr::from(*ip)),
            other => panic!("expected A record, got {other:?}"),
        };
        assert_eq!(
            core.tunnel
                .resolver()
                .reverse_lookup(fake_ip)
                .as_deref(),
            Some("hello.allowed.example")
        );

        // Reload to v2 (same fake-ip-range, ipv6 flipped to true):
        // existing fake-IP reverse mapping must survive hot reload!
        let s2 = sanitize_dingo_yaml(TEST_YAML_V2).expect("sanitize v2");
        core.reload(s2, true).await.expect("reload v2");
        assert!(core.ipv6);
        assert_eq!(
            core.tunnel
                .resolver()
                .reverse_lookup(fake_ip)
                .as_deref(),
            Some("hello.allowed.example"),
            "fake-IP pool must persist across reload when fake-ip-range is unchanged"
        );

        // Verify exact contract JSON keys from status snapshot.
        let status = core.telemetry.snapshot_status(&core.tunnel, true);
        let json = serde_json::to_value(&status).unwrap();
        let obj = json.as_object().expect("JSON object");
        for key in [
            "uploaded",
            "downloaded",
            "connections",
            "flows",
            "activeTcp",
            "partial",
        ] {
            assert!(obj.contains_key(key), "missing status key '{key}'");
        }
        assert_eq!(obj["uploaded"], 0);
        assert_eq!(obj["downloaded"], 0);
        assert_eq!(obj["activeTcp"], 0);
        assert_eq!(obj["partial"], false);
        assert!(obj["connections"].as_array().unwrap().is_empty());
        assert!(obj["flows"].as_array().unwrap().is_empty());

        core.begin_shutdown();
        meow_common::clear_host_resolver();
    }

    #[test]
    fn active_engine_guard_enforces_single_instance() {
        // Other tests start real engines, which hold the same process-wide slot.
        let _lock = ENGINE_TEST_LOCK.blocking_lock();
        let g1 = ActiveEngineGuard::acquire().expect("first acquire succeeds");
        assert!(ActiveEngineGuard::acquire().is_err());
        drop(g1);
        let g2 = ActiveEngineGuard::acquire().expect("re-acquire after drop succeeds");
        drop(g2);
    }

    /// Minimal MaxMind DB v2 IPv4 ASN writer for deterministic offline tests.
    /// Produces a real `GeoLite2-ASN` MMDB readable by `maxminddb::Reader::open_mmap`
    /// and `meow_rules::asn_index::AsnIndex::build`.
    fn build_test_asn_mmdb(entries: &[(ipnet::Ipv4Net, u32)]) -> Vec<u8> {
        #[derive(Clone, Copy)]
        enum Edge {
            Empty,
            Node(usize),
            Data(usize),
        }

        fn encode_type_len(buf: &mut Vec<u8>, ty: u8, len: usize) {
            assert!(len < 29, "test MMDB helper supports lengths < 29");
            if ty <= 7 {
                buf.push((ty << 5) | (len as u8));
            } else {
                buf.push(len as u8);
                buf.push(ty - 7);
            }
        }

        fn encode_str(buf: &mut Vec<u8>, s: &str) {
            encode_type_len(buf, 2, s.len());
            buf.extend_from_slice(s.as_bytes());
        }

        fn encode_uint(buf: &mut Vec<u8>, ty: u8, val: u64) {
            let be = val.to_be_bytes();
            let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len());
            let slice = &be[first_nonzero..];
            encode_type_len(buf, ty, slice.len());
            buf.extend_from_slice(slice);
        }

        let mut data = Vec::new();
        let mut nodes: Vec<[Edge; 2]> = vec![[Edge::Empty, Edge::Empty]];

        for &(net, asn) in entries {
            let data_offset = data.len();
            // Map(1): { "autonomous_system_number": uint32(asn) }
            encode_type_len(&mut data, 7, 1);
            encode_str(&mut data, "autonomous_system_number");
            encode_uint(&mut data, 6, u64::from(asn));

            let addr_bits = u32::from(net.network());
            let prefix = net.prefix_len() as usize;
            let mut cur = 0usize;
            for bit_idx in 0..prefix {
                let bit = ((addr_bits >> (31 - bit_idx)) & 1) as usize;
                if bit_idx + 1 == prefix {
                    nodes[cur][bit] = Edge::Data(data_offset);
                } else {
                    let next = match nodes[cur][bit] {
                        Edge::Node(idx) => idx,
                        _ => {
                            let idx = nodes.len();
                            nodes.push([Edge::Empty, Edge::Empty]);
                            nodes[cur][bit] = Edge::Node(idx);
                            idx
                        }
                    };
                    cur = next;
                }
            }
        }

        let node_count = nodes.len();
        let mut out = Vec::with_capacity(node_count * 6 + 16 + data.len() + 256);
        for [left, right] in nodes {
            for edge in [left, right] {
                let raw: u32 = match edge {
                    Edge::Empty => node_count as u32,
                    Edge::Node(idx) => idx as u32,
                    Edge::Data(off) => (node_count + 16 + off) as u32,
                };
                out.push(((raw >> 16) & 0xff) as u8);
                out.push(((raw >> 8) & 0xff) as u8);
                out.push((raw & 0xff) as u8);
            }
        }

        // 16-byte data section separator
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data);

        // Metadata marker + map(9)
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        encode_type_len(&mut out, 7, 9);
        encode_str(&mut out, "binary_format_major_version");
        encode_uint(&mut out, 5, 2);
        encode_str(&mut out, "binary_format_minor_version");
        encode_uint(&mut out, 5, 0);
        encode_str(&mut out, "build_epoch");
        encode_uint(&mut out, 9, 1_700_000_000);
        encode_str(&mut out, "database_type");
        encode_str(&mut out, "GeoLite2-ASN");
        encode_str(&mut out, "description");
        encode_type_len(&mut out, 7, 1);
        encode_str(&mut out, "en");
        encode_str(&mut out, "Dingo offline test ASN DB");
        encode_str(&mut out, "ip_version");
        encode_uint(&mut out, 5, 4);
        encode_str(&mut out, "languages");
        encode_type_len(&mut out, 11, 1);
        encode_str(&mut out, "en");
        encode_str(&mut out, "node_count");
        encode_uint(&mut out, 6, node_count as u64);
        encode_str(&mut out, "record_size");
        encode_uint(&mut out, 5, 24);

        out
    }

    /// Removes the synthetic ASN cache so no test sees another's database.
    struct TempHomeGuard(std::path::PathBuf);

    impl Drop for TempHomeGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ip_asn_cold_start_and_hot_reload_use_native_asn_cache_and_preserve_boundaries() {
        let _guard = ENGINE_TEST_LOCK.lock().await;
        // `set_home_dir` is first-write-wins process-wide, so use the shared
        // test home and keep only the ASN cache file under test clean.
        resource::clear();
        let home = crate::test_util::test_home().to_path_buf();
        let _ = std::fs::remove_file(home.join("GeoLite2-ASN.mmdb"));
        let _cleanup = TempHomeGuard(home.join("GeoLite2-ASN.mmdb"));
        assert_eq!(meow_common::resolved_home_dir(), home, "meow home_dir must point to isolated test dir");

        // 1. Cold start WITHOUT IP-ASN rules succeeds with no GeoLite2-ASN.mmdb on disk.
        let s_no_asn = sanitize_dingo_yaml(TEST_YAML_V1).expect("sanitize v1");
        let mut core = EngineCore::build_and_start(s_no_asn, false)
            .await
            .expect("cold start without IP-ASN");
        assert!(
            !meow_config::default_asn_path().exists(),
            "unused ASN DB must not be created when no IP-ASN rules exist"
        );

        // Allocate a Fake-IP before reload so we can verify preservation across
        // both failed and successful ASN hot reloads.
        let mut q = Message::new(0x1337, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(
            Name::from_str("asn-check.allowed.example.").unwrap(),
            RecordType::A,
        ));
        let resp_bytes =
            meow_dns::DnsServer::handle_query(&q.to_vec().unwrap(), &core.tunnel.resolver())
                .await
                .expect("DNS answer");
        let resp = Message::from_vec(&resp_bytes).unwrap();
        let fake_ip = match &resp.answers[0].data {
            RData::A(ip) => IpAddr::V4(Ipv4Addr::from(*ip)),
            other => panic!("expected A record, got {other:?}"),
        };

        // 2. Hot reload introducing IP-ASN when GeoLite2-ASN.mmdb is absent and
        // no resource source is configured (zero network wait): must fail closed and
        // leave the running V1 tunnel + Fake-IP pool untouched.
        let yaml_with_asn = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
proxies:
  - name: p-inline
    type: direct
  - name: p-inline-nr
    type: direct
  - name: p-single
    type: direct
  - name: p-single-nr
    type: direct
rule-providers:
  cf-classical:
    type: inline
    behavior: classical
    payload:
      - "IP-ASN,13335"
  google-classical-nr:
    type: inline
    behavior: classical
    payload:
      - "IP-ASN,15169,no-resolve"
rules:
  - RULE-SET,cf-classical,p-inline
  - RULE-SET,google-classical-nr,p-inline-nr
  - IP-ASN,13335,p-single
  - IP-ASN,15169,p-single-nr,no-resolve
  - MATCH,REJECT
"#;
        let s_asn_missing = sanitize_dingo_yaml(yaml_with_asn).expect("sanitize ASN config");
        let err = core
            .reload(s_asn_missing, false)
            .await
            .expect_err("missing ASN DB with unfetchable egress must fail reload closed");
        assert!(
            err.contains("GeoLite2-ASN"),
            "reload error should name GeoLite2-ASN: {err}"
        );
        assert!(
            err.contains("no engine resource source"),
            "reload error should say why the download failed: {err}"
        );
        // V1 Fake-IP and rules must remain completely intact after failed reload.
        assert_eq!(
            core.tunnel.resolver().reverse_lookup(fake_ip).as_deref(),
            Some("asn-check.allowed.example")
        );

        // 3. Populate native meow-config cache path (`<home>/GeoLite2-ASN.mmdb`)
        // with a real synthetic MaxMind DB v2 mapping:
        //   1.1.1.0/24 -> AS13335 (Cloudflare)
        //   8.8.8.0/24 -> AS15169 (Google)
        let mmdb_bytes = build_test_asn_mmdb(&[
            ("1.1.1.0/24".parse().unwrap(), 13335),
            ("8.8.8.0/24".parse().unwrap(), 15169),
        ]);
        let asn_cache_path = meow_config::default_asn_path();
        assert_eq!(asn_cache_path, home.join("GeoLite2-ASN.mmdb"));
        std::fs::write(&asn_cache_path, &mmdb_bytes).expect("write cached GeoLite2-ASN.mmdb");

        // 4. Hot reload now succeeds purely from the native on-disk cache
        // (even though MATCH is REJECT, proving zero network fetch is needed).
        let s_asn_reload = sanitize_dingo_yaml(yaml_with_asn).expect("sanitize ASN config");
        core.reload(s_asn_reload, true)
            .await
            .expect("hot reload with cached GeoLite2-ASN.mmdb must succeed");
        assert_eq!(
            core.tunnel.resolver().reverse_lookup(fake_ip).as_deref(),
            Some("asn-check.allowed.example"),
            "fake-IP pool must survive hot reload into IP-ASN rules"
        );

        // Verify rule semantics (classical inline, single-entry, no-resolve, dst-only)
        let route = core.tunnel.route_snapshot();
        assert_eq!(route.rules.len(), 5);
        // rules[0]: RULE-SET,cf-classical,p-inline (contains IP-ASN,13335 without no-resolve)
        assert!(route.rules[0].should_resolve_ip());
        // rules[1]: RULE-SET,google-classical-nr,p-inline-nr (only IP-ASN,15169,no-resolve)
        assert!(!route.rules[1].should_resolve_ip());
        // rules[2]: IP-ASN,13335,p-single (without no-resolve)
        assert!(route.rules[2].should_resolve_ip());
        // rules[3]: IP-ASN,15169,p-single-nr,no-resolve
        assert!(!route.rules[3].should_resolve_ip());

        let allow_all = |_: &str| true;
        let cf_dst = meow_common::Metadata {
            dst_ip: Some("1.1.1.1".parse().unwrap()),
            src_ip: Some("198.18.0.1".parse().unwrap()),
            ..Default::default()
        };
        let m_cf = route
            .compiled_rules
            .match_rules(&cf_dst, &route.rules, &allow_all)
            .expect("AS13335 destination must match");
        assert_eq!(m_cf.adapter_name, "p-inline");

        let google_dst = meow_common::Metadata {
            dst_ip: Some("8.8.8.8".parse().unwrap()),
            src_ip: Some("198.18.0.1".parse().unwrap()),
            ..Default::default()
        };
        let m_google = route
            .compiled_rules
            .match_rules(&google_dst, &route.rules, &allow_all)
            .expect("AS15169 destination must match");
        assert_eq!(m_google.adapter_name, "p-inline-nr");

        // Destination-only verification: src_ip in AS13335 with unrelated dst_ip
        // must NOT match IP-ASN (SRC-IP-ASN is never active).
        let swapped_src_only = meow_common::Metadata {
            src_ip: Some("1.1.1.1".parse().unwrap()),
            dst_ip: Some("9.9.9.9".parse().unwrap()),
            ..Default::default()
        };
        let m_swapped = route
            .compiled_rules
            .match_rules(&swapped_src_only, &route.rules, &allow_all)
            .expect("unmatched dst falls through to MATCH");
        assert_eq!(m_swapped.adapter_name, "REJECT");

        core.begin_shutdown();
        drop(core);

        // 5. Cold start WITH cached GeoLite2-ASN.mmdb and single-entry IP-ASN rules
        // (including no-resolve) + classical inline RULE-SET,no-resolve.
        let yaml_cold_asn = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
proxies:
  - name: p-cf
    type: direct
  - name: p-google-set
    type: direct
rule-providers:
  google-classical:
    type: inline
    behavior: classical
    payload:
      - "IP-ASN,15169"
rules:
  - IP-ASN,13335,p-cf,no-resolve
  - RULE-SET,google-classical,p-google-set,no-resolve
  - MATCH,REJECT
"#;
        let s_cold = sanitize_dingo_yaml(yaml_cold_asn).expect("sanitize cold ASN config");
        let cold_core = EngineCore::build_and_start(s_cold, false)
            .await
            .expect("cold start with cached GeoLite2-ASN.mmdb must succeed");
        let cold_route = cold_core.tunnel.route_snapshot();
        assert!(!cold_route.rules[0].should_resolve_ip());
        assert!(!cold_route.rules[1].should_resolve_ip());

        let m_cold_cf = cold_route
            .compiled_rules
            .match_rules(&cf_dst, &cold_route.rules, &allow_all)
            .expect("cold start single-entry IP-ASN,13335 must match");
        assert_eq!(m_cold_cf.adapter_name, "p-cf");
        assert_eq!(m_cold_cf.rule_type, meow_common::RuleType::IpAsn);

        let m_cold_google = cold_route
            .compiled_rules
            .match_rules(&google_dst, &cold_route.rules, &allow_all)
            .expect("cold start classical inline RULE-SET IP-ASN,15169 must match");
        assert_eq!(m_cold_google.adapter_name, "p-google-set");

        cold_core.begin_shutdown();
        meow_common::clear_host_resolver();
    }
}
