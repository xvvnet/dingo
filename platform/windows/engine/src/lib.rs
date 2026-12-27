//! Real Windows Wintun + `meow-rs` v0.32.0 proxy engine for Dingo.
//!
//! This crate is the thin Windows adapter over the shared, platform-independent
//! [`dingo_engine_shared`] crate (`crates/dingo-engine`): `EngineCore`, the
//! restricted YAML allowlist, DNS hijack, telemetry and the lwIP TCP/UDP relay
//! live there and are re-exported below. What stays here is Windows only:
//! Wintun adapter + split routes (`tun`), physical default-interface binding
//! and the protected engine home directory (`win_net`).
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

pub use dingo_engine_shared::{config, dns_hijack, probe, resource, routing, stats};

#[cfg(target_os = "windows")]
pub mod tun;
pub mod win_net;

#[cfg(target_os = "windows")]
use std::sync::Arc;
#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
use dingo_engine_shared::{ActiveEngineGuard, EngineCore};
#[cfg(target_os = "windows")]
use tracing::info;

use crate::config::{SanitizedConfig, sanitize_dingo_yaml};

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

        dingo_engine_shared::disable_external_plugins();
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

        // Re-verify the protected engine home directory before reload so any
        // on-demand geodata download (e.g. GeoLite2-ASN.mmdb for IP-ASN rules)
        // targets a non-reparse SYSTEM/Administrators-protected directory.
        win_net::ensure_engine_home_dir()
            .map_err(|e| format!("failed to verify protected engine home directory: {e}"))?;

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

    pub fn traffic(&self) -> Option<stats::Traffic> {
        #[cfg(target_os = "windows")]
        return Some(stats::Traffic::read(&self.running.as_ref()?.core.tunnel));
        #[cfg(not(target_os = "windows"))]
        None
    }

    /// What a diagnostic probe needs. Release the engine lock before running it.
    pub fn probe_handle(&self) -> Option<probe::ProbeHandle> {
        #[cfg(target_os = "windows")]
        return self.running.as_ref()?.core.probe_handle();
        #[cfg(not(target_os = "windows"))]
        None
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

    const TEST_YAML: &str = r#"
mode: rule
ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  nameserver:
    - 119.29.29.29
proxies:
  - name: p1
    type: direct
rules:
  - MATCH,p1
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

        let good = Engine::start(TEST_YAML, false);
        assert!(good.unwrap_err().contains("only supported on Windows"));
    }

    /// The Windows adapter keeps exposing the shared modules under their
    /// historical paths (`dingo_engine::config`, `::routing`, ...).
    #[test]
    fn shared_modules_stay_reachable_from_the_adapter() {
        assert_eq!(routing::DINGO_ADAPTER_NAME, "Dingo");
        assert!(config::sanitize_dingo_yaml(TEST_YAML).is_ok());
        let _ = dns_hijack::UDP_HIJACK_IN_FLIGHT;
        let _ = stats::TelemetryHub::new;
    }
}
