//! Android `VpnService` data channel for the shared Dingo engine.
//!
//! ```text
//!   Kotlin VpnService ── detachFd ──► Rust (OwnedFd)   ← the fd is owned here only
//!                                       │ raw IP packets (no JNI per packet)
//!                                       ▼
//!                          lwIP netstack (TCP / UDP / IPv6)
//!                       ┌──────────┴───────────┐
//!                  DNS :53 hijack         meow-rs tunnel → proxy / DIRECT
//!                (in-process Resolver)     (sockets `protect(fd)`-ed first)
//! ```
//!
//! Safety properties:
//! - **No loopback**: every outbound socket (proxy, DIRECT, DNS upstream,
//!   rule-provider / ASN fetch) is passed to the host's `protect(fd)` callback
//!   *before* `connect()`/`bind()`; a refusing callback fails the dial, and the
//!   engine refuses to start when a probe socket cannot be protected. TUN-subnet,
//!   broadcast and multicast destinations are dropped.
//! - **No external port**: the allowlisted config never yields a listener, DNS
//!   is answered in-TUN, and no DNS/controller port is ever bound.
//! - **Physical-network DNS**: hostnames of proxy servers resolve through the
//!   engine's own `meow-dns` resolver whose explicit IP upstreams are dialed on
//!   protected sockets (installed as the process `HostResolver`), so libc
//!   `getaddrinfo` is never the lookup path and cannot loop through the tunnel.
//! - **Rust owns the fd**: it is closed exactly once, on `stop()`/drop (and on
//!   every failed `start()`), and flows never block on a JNI call except
//!   `protect(fd)` itself.
//! - **Reconnect reclaim**: `stop()` aborts every flow, awaits the lwIP core's
//!   teardown (so the fd is closed and the next generation can start), clears
//!   the protector/resolver hooks and releases the process-wide engine slot.

mod fd;
mod protect;

#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use meow_tunnel::TrackedTcp;
use tracing::{info, warn};

pub use fd::TunFd;
pub use protect::ProtectFn;

use crate::config::{SanitizedConfig, sanitize_dingo_yaml};
use crate::netstack::NetstackHandle;
use crate::routing::{
    DINGO_TUN_DNS_V4, DINGO_TUN_DNS_V6, DINGO_TUN_IPV4, DINGO_TUN_IPV6, DINGO_TUN_MTU,
};
use crate::{ActiveEngineGuard, EngineCore};

/// Tokio workers for the engine runtime (mobile: keep the CPU wake-up budget small).
const ENGINE_WORKER_THREADS: usize = 2;
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// TUN interface parameters the host must configure on `VpnService.Builder`
/// so traffic reaches the engine (`addAddress`, `addDnsServer`, `setMtu`,
/// `addRoute`). The engine answers every `:53` flow in-process, so the DNS
/// server addresses are the in-TUN peers, never a real resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunParams {
    pub mtu: u16,
    pub ipv4_address: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub ipv4_dns: Ipv4Addr,
    /// `Some` only when the config enables IPv6.
    pub ipv6_address: Option<Ipv6Addr>,
    pub ipv6_prefix: u8,
    pub ipv6_dns: Option<Ipv6Addr>,
}

impl TunParams {
    /// Fixed Dingo TUN addressing for `ipv6` on/off.
    pub fn new(ipv6: bool) -> Self {
        Self {
            mtu: DINGO_TUN_MTU,
            ipv4_address: DINGO_TUN_IPV4.addr(),
            ipv4_prefix: DINGO_TUN_IPV4.prefix_len(),
            ipv4_dns: DINGO_TUN_DNS_V4,
            ipv6_address: ipv6.then(|| DINGO_TUN_IPV6.addr()),
            ipv6_prefix: DINGO_TUN_IPV6.prefix_len(),
            ipv6_dns: ipv6.then_some(DINGO_TUN_DNS_V6),
        }
    }
}

/// What the host needs to know about a config *before* it can build the VPN
/// interface for it. Produced without starting anything or touching any fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigInfo {
    pub ipv6: bool,
    /// Validated Fake-IP CIDR; the host should route it into the TUN.
    pub fake_ip_range: String,
    pub tun: TunParams,
}

/// Android TUN fd engine handle. All methods are synchronous and must be
/// called from a non-async thread (typically the JNI thread); callers
/// serialize access (`&mut self`).
pub struct AndroidEngine {
    running: Option<Running>,
    diagnostics: bool,
}

struct Running {
    runtime: tokio::runtime::Runtime,
    core: EngineCore,
    net: NetstackHandle,
    // Dropped after the runtime is gone so no dial races an uninstalled hook.
    protect: protect::ProtectGuard,
    active: ActiveEngineGuard,
}

impl std::fmt::Debug for AndroidEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AndroidEngine")
            .field("running", &self.running.is_some())
            .finish()
    }
}

impl AndroidEngine {
    /// Validate `yaml` without starting anything: reports the `ipv6` flag and
    /// Fake-IP range and the fixed [`TunParams`] so the host can establish the
    /// `VpnService` interface *before* handing the fd to [`Self::start`].
    pub fn inspect_config(yaml: &str) -> Result<ConfigInfo, String> {
        let sanitized = sanitize_dingo_yaml(yaml)?;
        Ok(ConfigInfo {
            ipv6: sanitized.ipv6,
            fake_ip_range: sanitized.fake_ip_range.to_string(),
            tun: TunParams::new(sanitized.ipv6),
        })
    }

    /// Fixed TUN parameters for `ipv6` (see [`TunParams`]).
    pub fn tun_params(ipv6: bool) -> TunParams {
        TunParams::new(ipv6)
    }

    /// Validate/sanitize `yaml`, take ownership of `tun`, install the host's
    /// `protect(fd)` hook, start the `meow-rs` core and pump packets between
    /// the fd and the lwIP netstack.
    ///
    /// `tun` is closed on every error return. `home` is an app-private,
    /// absolute directory (created if missing, must not be world-writable)
    /// used by meow for its on-disk caches (e.g. `GeoLite2-ASN.mmdb`).
    /// `protect` must report whether `VpnService.protect(fd)` succeeded and
    /// must not block for long; it runs on engine worker threads.
    pub fn start(
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: Arc<dyn Fn(i32) -> bool + Send + Sync>,
    ) -> Result<Self, String> {
        Self::start_inner(yaml, tun, home, protect, Platform::Android)
    }

    /// [`Self::start`] on a developer host, for tests that hold the other end of `tun`.
    #[cfg(feature = "host-test")]
    pub fn start_on_test_host(
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: ProtectFn,
    ) -> Result<Self, String> {
        Self::start_inner(yaml, tun, home, protect, Platform::Host)
    }

    pub(crate) fn start_inner(
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: ProtectFn,
        platform: Platform,
    ) -> Result<Self, String> {
        // Validate before touching anything else; `tun` drops (closes) on `?`.
        let sanitized = sanitize_dingo_yaml(yaml)?;
        if platform == Platform::Android && !cfg!(target_os = "android") {
            return Err(
                "the Android engine only runs on Android: outbound socket protection \
                 (VpnService.protect) does not exist on this platform"
                    .to_string(),
            );
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(
                "AndroidEngine::start must not be called from an async runtime".to_string(),
            );
        }
        let active = ActiveEngineGuard::acquire()?;
        prepare_home_dir(home)?;
        protect::probe(&protect)?;

        // Fail closed: the protector is installed BEFORE `build_config`, so DNS
        // bootstrap and HTTP rule-provider fetches are protected too.
        let protect_guard = protect::ProtectGuard::install(&protect);
        crate::disable_external_plugins();
        // `set_home_dir` is first-write-wins for the whole process: a start with
        // a different directory would silently keep using the first one, so
        // refuse instead of reading/writing caches somewhere the host did not
        // intend.
        meow_common::set_home_dir(home.to_path_buf());
        if meow_common::resolved_home_dir() != home {
            return Err(format!(
                "engine home is already fixed to a different directory for this process ({})",
                meow_common::resolved_home_dir().display()
            ));
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(ENGINE_WORKER_THREADS)
            .thread_name("dingo-engine")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create engine Tokio runtime: {e}"))?;

        let device = match runtime.block_on(async { TunFd::new(tun) }) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                runtime.shutdown_timeout(Duration::from_secs(1));
                return Err(format!("cannot use the TUN fd: {e}"));
            }
        };

        let ipv6 = sanitized.ipv6;
        let core = match runtime.block_on(EngineCore::build_and_start(sanitized, false)) {
            Ok(core) => core,
            Err(err) => {
                meow_common::clear_host_resolver();
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
                return Err(err);
            }
        };

        let net = match runtime.block_on(NetstackHandle::spawn(
            core.tunnel.clone(),
            Arc::clone(&core.telemetry),
            device,
            ipv6,
        )) {
            Ok(net) => net,
            Err(err) => {
                core.begin_shutdown();
                meow_common::clear_host_resolver();
                drop(core);
                runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
                return Err(err);
            }
        };

        info!("dingo-engine started on Android (ipv6={ipv6})");
        Ok(Self {
            running: Some(Running {
                runtime,
                core,
                net,
                protect: protect_guard,
                active,
            }),
            diagnostics: false,
        })
    }

    /// Whether the engine is started and its TUN data channel is healthy.
    pub fn is_running(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|r| r.net.exit_reason().is_none())
    }

    /// Why the TUN data channel ended on its own (fd closed/revoked, pump
    /// error), or `None` while healthy or stopped. After `Some`, the host
    /// should `stop()` and `start()` again with a fresh fd.
    pub fn data_channel_error(&self) -> Option<String> {
        self.running.as_ref().and_then(|r| r.net.exit_reason())
    }

    /// Whether the running config enabled IPv6. After a [`Self::reload`] the
    /// host must re-establish the `VpnService` interface when this changed
    /// (the engine cannot add or remove addresses on a host-owned TUN).
    pub fn ipv6_enabled(&self) -> bool {
        self.running.as_ref().is_some_and(|r| r.core.ipv6)
    }

    /// Opt in/out of completed-connection diagnostics in [`Self::status`] and
    /// subsequent [`Self::reload`]s. Off by default.
    pub fn set_diagnostics(&mut self, enabled: bool) {
        self.diagnostics = enabled;
        if let Some(r) = self.running.as_ref() {
            r.core
                .telemetry
                .set_diagnostics_enabled(enabled, &r.core.tunnel);
        }
    }

    /// Hot-reload configuration YAML. Invalid YAML is rejected without
    /// disrupting the running tunnel; the fd and live flows are kept.
    pub fn reload(&mut self, yaml: &str) -> Result<(), String> {
        let sanitized = sanitize_dingo_yaml(yaml)?;
        self.reload_sanitized(sanitized)
    }

    fn reload_sanitized(&mut self, sanitized: SanitizedConfig) -> Result<(), String> {
        let diagnostics = self.diagnostics;
        let running = self
            .running
            .as_mut()
            .ok_or_else(|| "engine is stopped".to_string())?;
        if let Some(reason) = running.net.exit_reason() {
            return Err(format!("TUN data channel closed: {reason}"));
        }
        let new_ipv6 = sanitized.ipv6;
        running
            .runtime
            .block_on(running.core.reload(sanitized, diagnostics))?;
        running.net.set_ipv6(new_ipv6);
        Ok(())
    }

    pub fn traffic(&self) -> Option<crate::stats::Traffic> {
        let running = self.running.as_ref()?;
        if running.net.exit_reason().is_some() {
            return None;
        }
        Some(crate::stats::Traffic::read(&running.core.tunnel))
    }

    /// What [`crate::probe`] needs. Release the engine lock before running one.
    pub fn probe_handle(&self) -> Option<crate::probe::ProbeHandle> {
        let running = self.running.as_ref()?;
        if running.net.exit_reason().is_some() {
            return None;
        }
        running.core.probe_handle()
    }

    /// Current bounded traffic, opt-in diagnostics and flow telemetry, in the
    /// same JSON shape as the Windows engine (`uploaded`, `downloaded`,
    /// `connections`, `flows`, `activeTcp`, `partial`). Errors when stopped or
    /// when the TUN data channel died, so a poll loop notices and reconnects.
    pub fn status(&mut self) -> Result<serde_json::Value, String> {
        let running = self
            .running
            .as_ref()
            .ok_or_else(|| "engine is stopped".to_string())?;
        if let Some(reason) = running.net.exit_reason() {
            return Err(format!("TUN data channel closed: {reason}"));
        }
        let payload = running
            .core
            .telemetry
            .snapshot_status(&running.core.tunnel, self.diagnostics);
        serde_json::to_value(&payload)
            .map_err(|e| format!("failed to serialize engine status: {e}"))
    }

    /// The physical default network changed (Wi-Fi <-> cellular, new
    /// `Network`): a protected socket stays on the network it connected on, so
    /// every tracked TCP flow, UDP session, pooled upstream DNS connection and
    /// pooled proxy session is torn down at once and redialed on the new
    /// network. No-op when stopped.
    pub fn network_changed(&mut self) {
        let Some(running) = self.running.as_ref() else {
            return;
        };
        let tunnel = running.core.tunnel.clone();
        let flush = running.runtime.block_on(async move {
            tunnel.flush_for_outbound_interface_change(
                TrackedTcp::Cancel,
                std::iter::empty::<Arc<dyn meow_common::Proxy>>(),
            )
        });
        info!(
            "dingo-engine network changed: closed {} TCP, {} UDP, {} pooled DNS connections",
            flush.tcp, flush.udp, flush.dns
        );
    }

    /// Stop everything: abort all flows, close the TUN fd, await the lwIP
    /// core's teardown, clear the protect/resolver hooks and release the
    /// engine slot. Idempotent; safe after the data channel already died.
    pub fn stop(&mut self) -> Result<(), String> {
        let Some(running) = self.running.take() else {
            return Ok(());
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            // Dropping a Tokio runtime inside a runtime panics; refuse and keep running.
            self.running = Some(running);
            return Err("AndroidEngine::stop must not be called from an async runtime".to_string());
        }
        let Running {
            runtime,
            core,
            net,
            protect,
            active,
        } = running;

        core.begin_shutdown();
        // Aborts the pumps; the TUN fd closes when their last reference drops,
        // and `shutdown` waits for the lwIP core's full teardown.
        let clean = runtime.block_on(net.shutdown());
        if !clean {
            warn!("dingo-engine: lwIP core teardown did not finish in time");
        }
        meow_common::clear_host_resolver();
        drop(core);
        runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
        // Hooks and the process-wide slot are released only after every task
        // that could dial has been dropped.
        drop(protect);
        drop(active);
        info!("dingo-engine stopped cleanly");
        Ok(())
    }
}

impl Drop for AndroidEngine {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Where the engine believes it runs; only tests use [`Platform::Host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    Android,
    #[cfg(any(test, feature = "host-test"))]
    Host,
}

/// Require an absolute, app-private (not world-writable) directory.
fn prepare_home_dir(home: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if !home.is_absolute() {
        return Err("engine home directory must be an absolute path".to_string());
    }
    std::fs::create_dir_all(home)
        .map_err(|e| format!("failed to create engine home directory: {e}"))?;
    let meta = std::fs::symlink_metadata(home)
        .map_err(|e| format!("failed to inspect engine home directory: {e}"))?;
    if !meta.is_dir() {
        return Err("engine home must be a real directory (not a symlink or file)".to_string());
    }
    if meta.permissions().mode() & 0o002 != 0 {
        return Err("engine home directory must not be world-writable".to_string());
    }
    Ok(())
}
