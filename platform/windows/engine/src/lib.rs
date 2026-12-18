//! Real Windows Wintun + `meow-rs` v0.29.0 proxy engine for Dingo.
//!
//! Public synchronous contract (per `contract.md`):
//! - `Engine::start(yaml: &str, diagnostics: bool) -> Result<Self, String>`
//! - `Engine::reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String>`
//! - `Engine::status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String>`
//! - `Engine::stop(&mut self) -> Result<(), String>`
//!
//! Security & networking invariants:
//! - Treats `yaml` as an untrusted privileged boundary (`config.rs`).
//! - Runs strictly with fixed Wintun adapter name `"Dingo"` (`198.18.0.1/30`,
//!   optional `fd6d:6577::1/126` when `ipv6: true`, MTU `1400`).
//! - Binds outbound sockets to the physical IPv4 default-route interface
//!   (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) before `build_config` and installs
//!   `meow_dns::ResolverHostHook` so proxy server lookups never loop through TUN.
//! - Answers UDP `:53` and TCP `:53` in-TUN via `meow_dns::DnsServer` without
//!   binding host port 53 or invoking upstream's PowerShell global DNS setter
//!   (OS DNS configuration is coordinated with `dingo-recovery`).
//! - Never logs YAML contents, passwords, tokens, or secrets.

pub mod config;
pub mod dns_hijack;
pub mod routing;
pub mod stats;
pub mod tun;
pub mod win_net;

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

use crate::config::{SanitizedConfig, sanitize_dingo_yaml, sanitize_error_message};
use crate::stats::TelemetryHub;

/// Process-global guard enforcing at most one running `Engine` instance
/// (lwIP's C PCB tables and meow's outbound/host-resolver hooks are process-wide).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
static ENGINE_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
struct ActiveEngineGuard;

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl ActiveEngineGuard {
    fn acquire() -> Result<Self, String> {
        ENGINE_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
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
/// -> stats pipeline is tested end-to-end on macOS without opening a TUN device.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) struct EngineCore {
    pub(crate) tunnel: Tunnel,
    pub(crate) telemetry: Arc<TelemetryHub>,
    rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
    rule_provider_refresh: Arc<RefreshSupervisor>,
    provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    pub(crate) ipv6: bool,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl EngineCore {
    pub(crate) async fn build_and_start(
        sanitized: SanitizedConfig,
        diagnostics: bool,
    ) -> Result<Self, String> {
        meow_config::set_external_plugins_allowed(false);

        // Pass `cache_dir = None` so untrusted HTTP rule-providers stay strictly
        // in-memory and never create/read config-controlled disk paths.
        let cfg = meow_config::build_config(sanitized.raw.clone(), None)
            .await
            .map_err(|e| format!("failed to build meow configuration: {}", sanitize_error_message(&e.to_string())))?;

        // Always route proxy-server hostname resolution through meow-dns over
        // our physical-interface-bound sockets so upstreams never loop via OS DNS.
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&cfg.dns.resolver),
                cfg.dns.proxy_resolver.clone(),
            ),
        ));

        let tunnel = Tunnel::new_with_slot(Arc::clone(&cfg.dns.resolver_slot));
        tunnel.set_dialer_registry(cfg.provider_dialer_registry.clone());
        tunnel.set_mode(cfg.general.mode);
        // Always populate bounded `recently_closed` + ConnNotes for truthful
        // local flow statistics independent of opt-in diagnostics.
        tunnel.set_connection_notes(true);
        tunnel.set_tcp_idle_timeout(cfg.general.tcp_idle_timeout);
        tunnel.update_routing(cfg.proxies, cfg.rules, cfg.dialer_registry);

        // Weak-gated background tasks: exit automatically once this engine stops.
        meow_tunnel::udp::spawn_nat_sweeper(
            &tunnel.inner().nat_table,
            meow_tunnel::udp::DEFAULT_UDP_IDLE,
            meow_tunnel::udp::DEFAULT_SWEEP_INTERVAL,
        );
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
            ipv6: sanitized.ipv6,
        })
    }

    /// Hot-reload routing, proxies, rule-providers, health checks, and DNS
    /// (preserving the live Fake-IP pool whenever `fake-ip-range` is unchanged).
    /// Any parse/build error leaves the running tunnel completely untouched.
    pub(crate) async fn reload(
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

        let rebuilt = tokio::task::spawn_blocking(move || {
            let empty_proxy_providers = HashMap::new();
            meow_config::rebuild_from_raw_runtime(
                &raw_for_rebuild,
                Some(&resolver_slot),
                &empty_proxy_providers,
                None,
                &provider_dialer_registry,
            )
        })
        .await
        .map_err(|e| format!("reload rebuild task panicked: {e}"))?
        .map_err(|e| format!("failed to rebuild routing config: {}", sanitize_error_message(&e.to_string())))?;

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
        self.tunnel.set_resolver(Arc::clone(&new_dns.resolver));
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&new_dns.resolver),
                new_dns.proxy_resolver.clone(),
            ),
        ));
        self.tunnel.set_mode(mode);
        self.tunnel.set_connection_notes(true);
        self.tunnel.set_tcp_idle_timeout(tcp_idle_timeout);
        self.tunnel
            .update_routing(rebuilt.proxies, rebuilt.rules, rebuilt.dialer_registry);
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

    pub(crate) fn begin_shutdown(&self) {
        self.tunnel.reconcile_health_checks(&[]);
        self.rule_provider_refresh
            .commit_registry(&self.rule_providers, HashMap::new());
        self.tunnel.statistics().close_all_connections();
        let _ = self.tunnel.close_all_udp_sessions();
        self.telemetry.reset();
    }
}

#[cfg(target_os = "windows")]
struct RunningEngine {
    runtime: tokio::runtime::Runtime,
    core: EngineCore,
    tun: tun::TunHandle,
    outbound_guard: meow_common::OutboundIfaceGuard,
    _active: ActiveEngineGuard,
}

/// Synchronous Dingo Windows TUN engine handle owned by `DingoService`.
pub struct Engine {
    #[cfg(target_os = "windows")]
    running: Option<RunningEngine>,
    #[cfg(not(target_os = "windows"))]
    _non_windows: (),
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(target_os = "windows")]
        let running = self.running.is_some();
        #[cfg(not(target_os = "windows"))]
        let running = false;
        f.debug_struct("Engine").field("running", &running).finish()
    }
}

impl Engine {
    /// Validate/sanitize `yaml`, bind outbound sockets to the physical uplink,
    /// start the `meow-rs` core, and bring up the fixed `"Dingo"` Wintun device.
    pub fn start(yaml: &str, diagnostics: bool) -> Result<Self, String> {
        let sanitized = sanitize_dingo_yaml(yaml)?;
        Self::start_sanitized(sanitized, diagnostics)
    }

    #[cfg(target_os = "windows")]
    fn start_sanitized(sanitized: SanitizedConfig, diagnostics: bool) -> Result<Self, String> {
        let active_guard = ActiveEngineGuard::acquire()?;

        meow_config::set_external_plugins_allowed(false);
        let home_dir = win_net::ensure_engine_home_dir()
            .map_err(|e| format!("failed to prepare protected engine home directory: {e}"))?;
        meow_common::set_home_dir(home_dir);

        // Fail closed: install outbound physical-interface binding BEFORE
        // `build_config` so DNS bootstrap and HTTP rule-provider fetches
        // cannot loop once split-default routes are installed.
        let physical_iface = win_net::detect_physical_default_interface().map_err(|e| {
            format!("cannot detect physical default network interface for anti-loop binding: {e}")
        })?;
        let outbound_guard = meow_common::install_outbound_interface(&physical_iface).map_err(|e| {
            format!(
                "failed to bind outbound sockets to physical interface '{physical_iface}': {e}"
            )
        })?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("dingo-engine")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create engine Tokio runtime: {e}"))?;

        let core = match runtime.block_on(EngineCore::build_and_start(sanitized, diagnostics)) {
            Ok(core) => core,
            Err(err) => {
                meow_common::clear_host_resolver();
                runtime.shutdown_timeout(Duration::from_secs(2));
                return Err(err);
            }
        };

        let tun = match runtime.block_on(tun::start_wintun(
            core.tunnel.clone(),
            Arc::clone(&core.telemetry),
            core.ipv6,
        )) {
            Ok(tun) => tun,
            Err(err) => {
                core.begin_shutdown();
                meow_common::clear_host_resolver();
                drop(core);
                runtime.shutdown_timeout(Duration::from_secs(2));
                return Err(err);
            }
        };

        outbound_guard.commit();
        info!(
            "dingo-engine started on Windows (uplink='{}', ipv6={})",
            outbound_guard.interface(),
            core.ipv6
        );

        Ok(Self {
            running: Some(RunningEngine {
                runtime,
                core,
                tun,
                outbound_guard,
                _active: active_guard,
            }),
        })
    }

    #[cfg(not(target_os = "windows"))]
    fn start_sanitized(_sanitized: SanitizedConfig, _diagnostics: bool) -> Result<Self, String> {
        Err("dingo-engine Wintun runtime is only supported on Windows".to_string())
    }

    /// Hot-reload configuration YAML and diagnostics opt-in state.
    /// Rejects invalid YAML without disrupting the running tunnel.
    pub fn reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String> {
        let sanitized = sanitize_dingo_yaml(yaml)?;
        self.reload_sanitized(sanitized, diagnostics)
    }

    #[cfg(target_os = "windows")]
    fn reload_sanitized(
        &mut self,
        sanitized: SanitizedConfig,
        diagnostics: bool,
    ) -> Result<(), String> {
        let running = self
            .running
            .as_mut()
            .ok_or_else(|| "engine is stopped".to_string())?;

        // Re-check physical uplink in case the host switched Ethernet <-> Wi-Fi.
        let mut candidate_binding = None;
        if let Ok(detected) = win_net::detect_physical_default_interface()
            && detected != running.outbound_guard.interface()
        {
            match meow_common::install_outbound_interface(&detected) {
                Ok(guard) => candidate_binding = Some(guard),
                Err(e) => {
                    tracing::warn!(
                        "failed to pre-install updated uplink '{detected}' during reload: {e}"
                    );
                }
            }
        }

        let old_ipv6 = running.core.ipv6;
        let new_ipv6 = sanitized.ipv6;

        if old_ipv6 != new_ipv6 {
            running.tun.reconfigure_ipv6(new_ipv6)?;
        }

        if let Err(err) = running
            .runtime
            .block_on(running.core.reload(sanitized, diagnostics))
        {
            if old_ipv6 != new_ipv6 {
                let _ = running.tun.reconfigure_ipv6(old_ipv6);
            }
            return Err(err);
        }

        if let Some(new_guard) = candidate_binding {
            new_guard.commit();
            running.outbound_guard = new_guard;
            running.core.tunnel.flush_for_outbound_interface_change(
                meow_tunnel::TrackedTcp::Cancel,
                std::iter::empty::<Arc<dyn meow_common::Proxy>>(),
            );
        }

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    fn reload_sanitized(
        &mut self,
        _sanitized: SanitizedConfig,
        _diagnostics: bool,
    ) -> Result<(), String> {
        Err("engine is not running on this platform".to_string())
    }

    /// Return current bounded traffic, opt-in diagnostics (`connections`), and
    /// local flow telemetry (`flows`, `activeTcp`, `partial`).
    pub fn status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String> {
        #[cfg(target_os = "windows")]
        {
            let running = self
                .running
                .as_ref()
                .ok_or_else(|| "engine is stopped".to_string())?;
            let payload = running
                .core
                .telemetry
                .snapshot_status(&running.core.tunnel, diagnostics);
            serde_json::to_value(&payload)
                .map_err(|e| format!("failed to serialize engine status: {e}"))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = diagnostics;
            Err("engine is not running on this platform".to_string())
        }
    }

    /// Cleanly stop the TUN device, remove split-default routes, release the
    /// outbound anti-loop binding, and shut down the engine runtime. Idempotent.
    pub fn stop(&mut self) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let Some(running) = self.running.take() else {
                return Ok(());
            };
            let RunningEngine {
                runtime,
                core,
                tun,
                outbound_guard,
                _active,
            } = running;

            core.begin_shutdown();
            // Tears down Wintun, deletes split routes before adapter close,
            // and awaits lwIP core PCB completion.
            runtime.block_on(tun.shutdown());
            meow_common::clear_host_resolver();
            // Only release outbound interface binding AFTER all TUN routes are gone.
            drop(outbound_guard);
            drop(core);
            runtime.shutdown_timeout(Duration::from_secs(3));
            drop(_active);
            info!("dingo-engine stopped cleanly");
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(())
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn public_api_signature_matches_contract() {
        let _: fn(&str, bool) -> Result<Engine, String> = Engine::start;
        let _: fn(&mut Engine, &str, bool) -> Result<(), String> = Engine::reload;
        let _: fn(&mut Engine, bool) -> Result<serde_json::Value, String> = Engine::status;
        let _: fn(&mut Engine) -> Result<(), String> = Engine::stop;
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn non_windows_start_validates_yaml_before_returning_platform_error() {
        let bad = Engine::start("external-ui: /etc/passwd\n", false);
        assert!(bad.unwrap_err().contains("external-ui"));

        let good = Engine::start(TEST_YAML_V1, false);
        assert!(good.unwrap_err().contains("only supported on Windows"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_meow_core_builds_answers_fakeip_reloads_and_reports_contract_status() {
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
        let g1 = ActiveEngineGuard::acquire().expect("first acquire succeeds");
        assert!(ActiveEngineGuard::acquire().is_err());
        drop(g1);
        let g2 = ActiveEngineGuard::acquire().expect("re-acquire after drop succeeds");
        drop(g2);
    }
}
