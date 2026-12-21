//! Real Windows Wintun adapter lifecycle for `"Dingo"`.
//!
//! The lwIP userspace TCP/IP stack, in-TUN DNS hijack, TCP/UDP flow relay and
//! flow telemetry are shared with Android and live in
//! [`dingo_engine_shared::netstack`]; this module only owns what is Windows
//! specific:
//! - The Windows adapter alias is strictly fixed to `"Dingo"` (no `-1..4` suffixing).
//! - Upstream `tun/dns.rs` (PowerShell global DNS mutations across all adapters)
//!   and `tun/local_dns.rs` (loopback port-53 bindings) are never compiled or invoked.
//! - Wintun device creation, address assignment and split-default route
//!   install/teardown ordering (routes are removed BEFORE the adapter closes).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use dingo_engine_shared::netstack::{
    CORE_TEARDOWN_TIMEOUT, NetstackReady, PacketDevice, run_netstack,
};
use dingo_engine_shared::routing::{
    DINGO_ADAPTER_NAME, DINGO_TUN_IPV4, DINGO_TUN_IPV6, DINGO_TUN_MTU, TunNets,
};
use dingo_engine_shared::stats::TelemetryHub;
use meow_tunnel::Tunnel;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{error, info, warn};

use crate::win_net::{self, RouteGuard};

const MAX_TUN_RETRIES: u32 = 5;
const TUN_RETRY_DELAY: Duration = Duration::from_millis(500);
const TUN_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Handle to the running `"Dingo"` Wintun device, split routes, and lwIP stack.
pub struct TunHandle {
    pub task: JoinHandle<()>,
    pub core_done: watch::Receiver<bool>,
    pub if_index: u32,
    pub routes: Arc<Mutex<RouteGuard>>,
    pub tun_nets: Arc<RwLock<TunNets>>,
}

impl TunHandle {
    /// Reconfigure IPv6 address & IPv6 split routes in-place on `"Dingo"`
    /// during `Engine::reload` without dropping the Wintun adapter.
    pub fn reconfigure_ipv6(&self, enable_ipv6: bool) -> Result<(), String> {
        let v6_addr = enable_ipv6.then_some(DINGO_TUN_IPV6);
        if enable_ipv6 {
            win_net::configure_addresses(self.if_index, DINGO_TUN_IPV4, v6_addr)
                .map_err(|e| format!("failed to reconfigure Dingo IPv6 address: {e}"))?;
            if let Err(e) = self.routes.lock().set_ipv6_routes(true) {
                let _ = win_net::configure_addresses(self.if_index, DINGO_TUN_IPV4, None);
                return Err(format!("failed to update Dingo IPv6 split routes: {e}"));
            }
        } else {
            self.routes
                .lock()
                .set_ipv6_routes(false)
                .map_err(|e| format!("failed to remove Dingo IPv6 split routes: {e}"))?;
            win_net::configure_addresses(self.if_index, DINGO_TUN_IPV4, None)
                .map_err(|e| format!("failed to clear Dingo IPv6 address: {e}"))?;
        }
        *self.tun_nets.write() = TunNets::new(enable_ipv6);
        Ok(())
    }

    /// Abort the TUN runner and await complete route deletion, Wintun close,
    /// and lwIP core PCB teardown before returning.
    pub async fn shutdown(mut self) {
        self.task.abort();
        let _ = self.task.await;
        let _ = timeout(
            CORE_TEARDOWN_TIMEOUT,
            self.core_done.wait_for(|done| *done),
        )
        .await;
    }
}

/// Owns the Wintun adapter alongside its split-default `RouteGuard`.
/// `Drop::drop` removes all split routes *before* `device` drops (which
/// destroys the Wintun adapter), ensuring Windows route deletion always
/// targets a live adapter.
struct TunDevice {
    routes: Arc<Mutex<RouteGuard>>,
    device: tun_rs::AsyncDevice,
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        self.routes.lock().clear_all();
    }
}

impl PacketDevice for TunDevice {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.device.recv(buf).await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.device.send(packet).await.map(|_| ())
    }
}

struct ReadyInfo {
    core_done: watch::Receiver<bool>,
    if_index: u32,
    routes: Arc<Mutex<RouteGuard>>,
    tun_nets: Arc<RwLock<TunNets>>,
}

/// Start the fixed `"Dingo"` Wintun device + lwIP stack + split routes,
/// waiting until device, routes, and stack are live before returning.
pub async fn start_wintun(
    tunnel: Tunnel,
    telemetry: Arc<TelemetryHub>,
    ipv6: bool,
) -> Result<TunHandle, String> {
    let (ready_tx, ready_rx) = oneshot::channel::<Result<ReadyInfo, String>>();
    let task = tokio::spawn(run_wintun_task(tunnel, telemetry, ipv6, ready_tx));

    match timeout(TUN_STARTUP_TIMEOUT, ready_rx).await {
        Ok(Ok(Ok(info))) => Ok(TunHandle {
            task,
            core_done: info.core_done,
            if_index: info.if_index,
            routes: info.routes,
            tun_nets: info.tun_nets,
        }),
        Ok(Ok(Err(msg))) => {
            task.abort();
            let _ = task.await;
            Err(msg)
        }
        Ok(Err(_)) => {
            task.abort();
            let _ = task.await;
            Err("Wintun startup exited unexpectedly before signaling readiness".to_string())
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            Err(format!(
                "Wintun startup timed out after {}s",
                TUN_STARTUP_TIMEOUT.as_secs()
            ))
        }
    }
}

async fn run_wintun_task(
    tunnel: Tunnel,
    telemetry: Arc<TelemetryHub>,
    ipv6: bool,
    ready_tx: oneshot::Sender<Result<ReadyInfo, String>>,
) {
    let mut ready_tx = Some(ready_tx);
    if let Err(err) = run_wintun_inner(tunnel, telemetry, ipv6, &mut ready_tx).await {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(err));
        } else {
            error!("Dingo Wintun loop terminated: {err}");
        }
    }
}

async fn run_wintun_inner(
    tunnel: Tunnel,
    telemetry: Arc<TelemetryHub>,
    ipv6: bool,
    ready_tx: &mut Option<oneshot::Sender<Result<ReadyInfo, String>>>,
) -> Result<(), String> {
    let wintun_path =
        win_net::resolve_wintun_dll().map_err(|e| format!("failed to locate wintun.dll: {e}"))?;
    let wintun_str = wintun_path.to_string_lossy().into_owned();

    let (device, if_index) = create_fixed_dingo_adapter(&wintun_str, ipv6).await?;

    let route_guard = tokio::task::spawn_blocking(move || RouteGuard::setup(if_index, ipv6))
        .await
        .map_err(|e| format!("route setup task panicked: {e}"))?
        .map_err(|e| format!("failed to install Dingo split routes: {e}"))?;
    let routes = Arc::new(Mutex::new(route_guard));

    let tun_device = Arc::new(TunDevice {
        routes: Arc::clone(&routes),
        device,
    });

    // The shared netstack gates lwIP construction on any previous generation's
    // teardown, runs both pumps (device dropped before the lwIP halves), the
    // UDP loop and the TCP accept loop, and reports readiness once live.
    run_netstack(
        tunnel,
        telemetry,
        tun_device,
        ipv6,
        DINGO_TUN_MTU,
        |NetstackReady { core_done, tun_nets }| {
            info!(
                "Dingo Wintun started (adapter='{}', if_index={}, ipv4={}, ipv6={}, mtu={})",
                DINGO_ADAPTER_NAME,
                if_index,
                DINGO_TUN_IPV4,
                if ipv6 {
                    DINGO_TUN_IPV6.to_string()
                } else {
                    "disabled".to_string()
                },
                DINGO_TUN_MTU,
            );
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(ReadyInfo {
                    core_done,
                    if_index,
                    routes,
                    tun_nets,
                }));
            }
        },
    )
    .await
}

async fn create_fixed_dingo_adapter(
    wintun_file: &str,
    ipv6: bool,
) -> Result<(tun_rs::AsyncDevice, u32), String> {
    let mut last_err: Option<String> = None;

    for attempt in 0..MAX_TUN_RETRIES {
        let wintun_str = wintun_file.to_string();
        let v6_net = ipv6.then_some(DINGO_TUN_IPV6);
        let res = tokio::task::spawn_blocking(move || -> io::Result<(tun_rs::AsyncDevice, u32)> {
            if let Ok(true) = win_net::adapter_exists(DINGO_ADAPTER_NAME) {
                warn!(
                    "Wintun adapter '{}' already exists; opening and reconfiguring in-place",
                    DINGO_ADAPTER_NAME
                );
            }
            let device = tun_rs::DeviceBuilder::new()
                .name(DINGO_ADAPTER_NAME)
                .mtu(DINGO_TUN_MTU)
                .wintun_file(wintun_str)
                .wintun_log(false)
                .build_async()?;
            let if_index = device.if_index()?;
            win_net::configure_addresses(if_index, DINGO_TUN_IPV4, v6_net)?;
            Ok((device, if_index))
        })
        .await;

        match res {
            Ok(Ok(pair)) => return Ok(pair),
            Ok(Err(e)) => {
                warn!(
                    "Wintun adapter '{}' setup attempt {}/{} failed: {e}",
                    DINGO_ADAPTER_NAME,
                    attempt + 1,
                    MAX_TUN_RETRIES
                );
                last_err = Some(e.to_string());
            }
            Err(e) => {
                last_err = Some(format!("adapter setup task panicked: {e}"));
            }
        }

        if attempt + 1 < MAX_TUN_RETRIES {
            tokio::time::sleep(TUN_RETRY_DELAY).await;
        }
    }

    Err(format!(
        "failed to create or configure Wintun adapter '{}' after {MAX_TUN_RETRIES} attempts: {}",
        DINGO_ADAPTER_NAME,
        last_err.unwrap_or_else(|| "unknown error".to_string())
    ))
}
