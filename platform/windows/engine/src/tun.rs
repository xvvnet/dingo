//! Real Windows Wintun + lwIP userspace TCP/IP stack inbound for `"Dingo"`.
//!
//! Deliberately replaces `meow-listener`'s `TunListener` so that:
//! - The Windows adapter alias is strictly fixed to `"Dingo"` (no `-1..4` suffixing).
//! - Upstream `tun/dns.rs` (PowerShell global DNS mutations across all adapters)
//!   and `tun/local_dns.rs` (loopback port-53 bindings) are never compiled or invoked.
//! - Both UDP `:53` and TCP `:53` arriving on `"Dingo"` are answered in-process
//!   by `dns_hijack` via `meow_dns::DnsServer`.
//! - Every TUN UDP flow is tracked in `TelemetryHub` with truthful status and
//!   bounded memory, matching TCP flow statistics.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::StreamExt;
use meow_common::{ConnType, Metadata, Network, ProxyConn};
use meow_tunnel::{MatchedRule, PreHandleVerdict, ResolvedTarget, Tunnel, UsingProxy};
use parking_lot::RwLock;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tracing::{debug, info};

use crate::dns_hijack::{self, UDP_HIJACK_IN_FLIGHT, UdpReplyMsg, dispatch_udp_dns_query};
use crate::routing::{TunNets, is_looping_dst};
use crate::stats::{
    FlowStatus, TelemetryHub, classify_meow_error, is_blocked_proxy, now_unix_ms_u64,
};

/// Post-handshake sniff window for TCP flows accepted by lwIP (mihomo parity).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const TUN_SNIFF_WINDOW: Duration = Duration::from_millis(200);
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const TUN_FIRST_READ: usize = 256;

/// Bounded concurrent TUN TCP flows.
pub const MAX_TUN_TCP_CONNECTIONS: usize = 256;

/// Bounded TUN UDP flow-table entries (LRU eviction on saturation).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const MAX_UDP_FLOWS: usize = 1024;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const UDP_DATAGRAM_BUF: usize = 65535;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const UDP_FLOW_QUEUE: usize = 64;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const UDP_REPLY_QUEUE: usize = 512;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const UDP_SWEEP_INTERVAL: u32 = 256;

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
static UDP_ACTIVITY_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn udp_activity_ms() -> u64 {
    UDP_ACTIVITY_EPOCH.elapsed().as_millis() as u64
}

/// Process-global serialization barrier for lwIP generations (meow-rs #514).
/// `lwip::NetStack` owns process-global C PCB lists, so a successor stack must
/// await the previous core's `core_done` signal before construction.
#[cfg(target_os = "windows")]
static PREVIOUS_CORE: tokio::sync::Mutex<Option<tokio::sync::watch::Receiver<bool>>> =
    tokio::sync::Mutex::const_new(None);

#[cfg(target_os = "windows")]
pub const CORE_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Sniff the client's first payload within [`TUN_SNIFF_WINDOW`].
///
/// - `Ok(bytes)` — client spoke first; replay as prefix.
/// - `Ok(empty)` — silent server-first protocol (SSH/SMTP/etc.); dial with empty prefix.
/// - `Err(_)` — peer closed or reset before sending data; drop before matching/dialing.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) async fn sniff_first_payload<R>(tcp: &mut R) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; TUN_FIRST_READ];
    let Ok(read) = timeout(TUN_SNIFF_WINDOW, tcp.read(&mut buf)).await else {
        return Ok(Vec::new());
    };
    let n = read?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed before sending payload",
        ));
    }
    buf.truncate(n);
    Ok(buf)
}

/// Dispatch one accepted lwIP TCP stream:
/// - Port 53 is answered in-process by `dns_hijack::handle_tcp_dns_stream`.
/// - All other ports route through `meow_tunnel::tcp::handle_tcp`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) async fn dispatch_tcp_flow(
    tunnel: Tunnel,
    tcp: lwip::TcpStream,
    prefix: Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    tcp_dns_permits: Arc<Semaphore>,
) {
    if dst.port() == 53 {
        let Ok(_permit) = tcp_dns_permits.try_acquire_owned() else {
            debug!("tun tcp dns-hijack saturated; dropping TCP :53 flow from {src}");
            return;
        };
        let resolver = tunnel.resolver();
        dns_hijack::handle_tcp_dns_stream(tcp, prefix, resolver).await;
        return;
    }

    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Tun,
        src_ip: Some(src.ip()),
        src_port: src.port(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        in_name: "dingo-tun".into(),
        ..Default::default()
    };

    meow_tunnel::tcp::handle_tcp(
        tunnel.inner(),
        Box::new(TunTcpConn {
            prefix,
            pos: 0,
            inner: std::sync::Mutex::new(tcp),
        }),
        metadata,
    )
    .await;
}

/// Netstack TCP stream paired with its already-sniffed prefix bytes.
/// Wrapping `inner` in `std::sync::Mutex` provides `Sync` (required by `ProxyConn`)
/// for any `Send` stream; each flow is polled exclusively by one task.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
struct TunTcpConn<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: std::sync::Mutex<S>,
}

impl<S: AsyncRead + Unpin> AsyncRead for TunTcpConn<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rest = &this.prefix[this.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TunTcpConn<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> ProxyConn for TunTcpConn<S> {}

// ---------------------------------------------------------------------------
// Tracked TUN UDP Dispatch + In-TUN UDP :53 Hijack
// ---------------------------------------------------------------------------

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
type UdpFlowKey = (SocketAddr, SocketAddr);

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
struct UdpFlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_activity: Arc<AtomicU64>,
}

/// Drive lwIP's packet-level UDP socket:
/// 1. Answer all UDP `:53` queries in-process via `dns_hijack` (checked BEFORE
///    `is_looping_dst` so queries to `198.18.0.2:53` / `fd6d:6577::2:53` work).
/// 2. Drop broadcast, multicast, and non-DNS packets targeting `"Dingo"`'s subnet.
/// 3. Maintain a bounded LRU UDP flow table (`MAX_UDP_FLOWS = 1024`) whose flow
///    tasks record truthful outcomes and byte counters in `TelemetryHub`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) async fn run_udp_loop(
    tunnel: Tunnel,
    udp_socket: Box<lwip::UdpSocket>,
    tun_nets: Arc<RwLock<TunNets>>,
    telemetry: Arc<TelemetryHub>,
) {
    let (write_half, mut read_half) = udp_socket.split();
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReplyMsg>(UDP_REPLY_QUEUE);

    let writer_task = tokio::spawn(async move {
        while let Some((data, src, dst)) = reply_rx.recv().await {
            if let Err(e) = write_half.send_to(&data, &src, &dst) {
                if e.kind() == io::ErrorKind::WouldBlock {
                    continue;
                }
                debug!("tun UDP write half closed: {e}");
                break;
            }
        }
    });

    let mut flows: HashMap<UdpFlowKey, UdpFlowEntry> = HashMap::new();
    let mut sweep_countdown = UDP_SWEEP_INTERVAL;
    let hijack_permits = Arc::new(Semaphore::new(UDP_HIJACK_IN_FLIGHT));
    let hijack_dropped = AtomicU64::new(0);

    while let Some((data, src, dst)) = read_half.next().await {
        if dst.port() == 53 {
            let resolver = tunnel.resolver();
            dispatch_udp_dns_query(
                data,
                src,
                dst,
                resolver,
                &reply_tx,
                &hijack_permits,
                &hijack_dropped,
            );
            continue;
        }

        let current_nets = *tun_nets.read();
        if is_looping_dst(dst.ip(), current_nets) {
            debug!("tun UDP: dropping looping/broadcast/multicast dst {dst}");
            continue;
        }

        sweep_countdown -= 1;
        if sweep_countdown == 0 {
            sweep_countdown = UDP_SWEEP_INTERVAL;
            flows.retain(|_, e| !e.tx.is_closed());
        }

        let key = (src, dst);
        let data = match flows.get(&key) {
            Some(entry) => {
                entry
                    .last_activity
                    .store(udp_activity_ms(), Ordering::Relaxed);
                match entry.tx.try_send(data) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(data)) => {
                        flows.remove(&key);
                        data
                    }
                }
            }
            None => data,
        };

        let mut probe = Metadata {
            network: Network::Udp,
            dst_ip: Some(dst.ip()),
            dst_port: dst.port(),
            ..Default::default()
        };
        if matches!(
            tunnel.inner().pre_handle_metadata(&mut probe),
            PreHandleVerdict::Drop
        ) {
            debug!("tun UDP: drop datagram to unmapped fake-ip {dst}");
            continue;
        }

        if flows.len() >= MAX_UDP_FLOWS {
            evict_udp_lru(&mut flows);
        }

        let (tx, rx) = mpsc::channel(UDP_FLOW_QUEUE);
        if tx.try_send(data).is_err() {
            continue;
        }
        let last_activity = Arc::new(AtomicU64::new(udp_activity_ms()));
        flows.insert(
            key,
            UdpFlowEntry {
                tx,
                last_activity: Arc::clone(&last_activity),
            },
        );

        let flow_tunnel = tunnel.clone();
        let flow_reply_tx = reply_tx.clone();
        let flow_telemetry = Arc::clone(&telemetry);
        tokio::spawn(async move {
            if let Err(e) = relay_udp_flow(
                &flow_tunnel,
                &flow_telemetry,
                rx,
                flow_reply_tx,
                key,
                last_activity,
            )
            .await
            {
                debug!("tun UDP {src} -> {dst}: {e}");
            }
        });
    }

    // Closing `flows` signals every UDP flow task to exit cleanly.
    drop(flows);
    drop(reply_tx);
    writer_task.abort();
    let _ = writer_task.await;
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn evict_udp_lru(flows: &mut HashMap<UdpFlowKey, UdpFlowEntry>) {
    flows.retain(|_, e| !e.tx.is_closed());
    if flows.len() >= MAX_UDP_FLOWS
        && let Some(victim) = flows
            .iter()
            .min_by_key(|(_, e)| e.last_activity.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
    {
        flows.remove(&victim);
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
async fn relay_udp_flow(
    tunnel: &Tunnel,
    telemetry: &Arc<TelemetryHub>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    reply_tx: mpsc::Sender<UdpReplyMsg>,
    key: UdpFlowKey,
    last_activity: Arc<AtomicU64>,
) -> Result<(), String> {
    let (src, dst) = key;
    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Tun,
        src_ip: Some(src.ip()),
        src_port: src.port(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        in_name: "dingo-tun".into(),
        ..Default::default()
    };

    let inner = tunnel.inner();
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        PreHandleVerdict::Drop
    ) {
        return Err("unmapped fake-ip destination".to_string());
    }

    let started_at = now_unix_ms_u64();
    inner.pre_resolve(&mut metadata).await;
    inner.resolve_udp_dst(&mut metadata).await;

    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = inner.resolve_proxy(&metadata).await
    else {
        return Err("no matching rule for UDP flow".to_string());
    };

    if is_blocked_proxy(proxy.as_ref(), &metadata) {
        telemetry.record_immediate_udp_outcome(
            tunnel,
            &metadata,
            &rule_name,
            &rule_payload,
            proxy.as_ref(),
            started_at,
            FlowStatus::Blocked,
        );
        return Err("rejected by rule".to_string());
    }

    let Some(dst_ip) = metadata.dst_ip else {
        telemetry.record_immediate_udp_outcome(
            tunnel,
            &metadata,
            &rule_name,
            &rule_payload,
            proxy.as_ref(),
            started_at,
            FlowStatus::Failed,
        );
        return Err("UDP destination could not be resolved".to_string());
    };
    let dst_addr = SocketAddr::new(dst_ip, metadata.dst_port);

    info!(
        "UDP {} --> {} match {} using {}",
        src,
        metadata.remote_address(),
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    let mut flush = inner.udp_flush_watch();
    let conn: Arc<dyn meow_common::ProxyPacketConn> =
        match inner.dial_udp(proxy.as_ref(), &metadata).await {
            Ok(c) => Arc::from(c),
            Err(e) => {
                telemetry.record_immediate_udp_outcome(
                    tunnel,
                    &metadata,
                    &rule_name,
                    &rule_payload,
                    proxy.as_ref(),
                    started_at,
                    classify_meow_error(&e),
                );
                return Err(format!("dial_udp via {}: {e}", proxy.name()));
            }
        };
    // Drop route snapshot after dial so long-lived flows don't pin old generations.
    drop(_route);

    let flow_guard =
        telemetry.start_udp_flow(tunnel, &metadata, &rule_name, &rule_payload, proxy.as_ref());
    let flow_handle = flow_guard.handle();

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(UDP_FLOW_QUEUE);
    let mut reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        let flow_handle = flow_handle.clone();
        async move {
            let mut rbuf = vec![0u8; UDP_DATAGRAM_BUF];
            loop {
                match conn.read_packet(&mut rbuf).await {
                    Ok((n, _from)) => {
                        flow_handle.add_download(n as u64);
                        if up_tx.send(rbuf[..n].to_vec()).await.is_err() {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        flow_handle.set_outcome(classify_meow_error(&e));
                        return Err(format!("downstream read: {e}"));
                    }
                }
            }
        }
    });

    let idle = sleep(UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    let result = loop {
        tokio::select! {
            () = &mut idle => break Ok(()),
            () = flush.flushed() => break Ok(()),
            queued = rx.recv() => match queued {
                Some(data) => {
                    let n = data.len() as u64;
                    if let Err(e) = conn.write_packet(&data, &dst_addr).await {
                        flow_guard.set_outcome(classify_meow_error(&e));
                        break Err(format!("upstream write {dst_addr}: {e}"));
                    }
                    flow_guard.add_upload(n);
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                }
                None => break Ok(()),
            },
            received = up_rx.recv() => match received {
                Some(data) => {
                    if reply_tx.send((data, dst, src)).await.is_err() {
                        break Ok(());
                    }
                    last_activity.store(udp_activity_ms(), Ordering::Relaxed);
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                }
                None => break Err(match (&mut reply_task).await {
                    Ok(Err(e)) => e,
                    Ok(Ok(())) => "downstream reader exited".to_string(),
                    Err(e) => format!("downstream reader task: {e}"),
                }),
            },
        }
    };

    reply_task.abort();
    let _ = conn.close();
    drop(flow_guard);
    result
}

// ---------------------------------------------------------------------------
// Windows Wintun Lifecycle & Packet Pumps
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub use windows_tun::{TunHandle, start_wintun};

#[cfg(target_os = "windows")]
mod windows_tun {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use futures::stream::{SplitSink, SplitStream};
    use futures::{SinkExt, StreamExt};
    use lwip::NetStack;
    use meow_tunnel::Tunnel;
    use parking_lot::{Mutex, RwLock};
    use tokio::sync::{Semaphore, oneshot, watch};
    use tokio::task::{AbortHandle, JoinHandle};
    use tokio::time::timeout;
    use tracing::{debug, error, info, warn};

    use super::{
        CORE_TEARDOWN_TIMEOUT, MAX_TUN_TCP_CONNECTIONS, PREVIOUS_CORE, dispatch_tcp_flow,
        run_udp_loop, sniff_first_payload,
    };
    use crate::dns_hijack::TCP_HIJACK_IN_FLIGHT;
    use crate::routing::{
        DINGO_ADAPTER_NAME, DINGO_TUN_IPV4, DINGO_TUN_IPV6, DINGO_TUN_MTU, TunNets, is_looping_dst,
    };
    use crate::stats::TelemetryHub;
    use crate::win_net::{self, RouteGuard};

    const PACKET_BUF: usize = 65535;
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

    /// Load-bearing field order: `device` drops BEFORE `half`, so the Wintun
    /// adapter and routes close BEFORE `lwip::NetStack`'s `core_done` fires.
    struct PumpEnd<D, H> {
        device: D,
        half: H,
    }

    struct TaskGroup {
        owned: Vec<JoinHandle<()>>,
        tracked: Vec<AbortHandle>,
    }

    impl TaskGroup {
        fn new() -> Self {
            Self {
                owned: Vec::new(),
                tracked: Vec::new(),
            }
        }

        fn track<T>(&mut self, h: &JoinHandle<T>) {
            self.tracked.retain(|a| !a.is_finished());
            self.tracked.push(h.abort_handle());
        }

        fn spawn(&mut self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
            self.owned.retain(|h| !h.is_finished());
            self.owned.push(tokio::spawn(fut));
        }

        async fn shutdown(mut self) {
            for a in self.tracked.drain(..) {
                a.abort();
            }
            for h in &self.owned {
                h.abort();
            }
            for h in self.owned.drain(..) {
                let _ = h.await;
            }
        }
    }

    impl Drop for TaskGroup {
        fn drop(&mut self) {
            for a in &self.tracked {
                a.abort();
            }
            for h in &self.owned {
                h.abort();
            }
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
        let wintun_path = win_net::resolve_wintun_dll()
            .map_err(|e| format!("failed to locate wintun.dll: {e}"))?;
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

        // Gate lwIP NetStack construction on any previous generation's teardown.
        let mut prev_slot = PREVIOUS_CORE.lock().await;
        if let Some(mut prev_done) = prev_slot.clone()
            && timeout(CORE_TEARDOWN_TIMEOUT, prev_done.wait_for(|done| *done))
                .await
                .is_err()
        {
            return Err(format!(
                "previous lwIP core did not finish teardown within {}s",
                CORE_TEARDOWN_TIMEOUT.as_secs()
            ));
        }
        let (stack, mut tcp_listener, udp_socket) =
            NetStack::new().map_err(|e| format!("failed to initialize lwIP netstack: {e}"))?;
        let core_done = stack.core_done();
        *prev_slot = Some(core_done.clone());
        drop(prev_slot);

        let tun_nets = Arc::new(RwLock::new(TunNets::new(ipv6)));
        let (stack_sink, stack_stream) = stack.split();

        let mut pump_in = tokio::spawn(device_to_stack(PumpEnd {
            device: Arc::clone(&tun_device),
            half: stack_sink,
        }));
        let mut pump_out = tokio::spawn(stack_to_device(PumpEnd {
            device: tun_device,
            half: stack_stream,
        }));

        let mut tasks = TaskGroup::new();
        tasks.track(&pump_in);
        tasks.track(&pump_out);
        tasks.spawn(run_udp_loop(
            tunnel.clone(),
            udp_socket,
            Arc::clone(&tun_nets),
            Arc::clone(&telemetry),
        ));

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
                tun_nets: Arc::clone(&tun_nets),
            }));
        }

        let tcp_limit = Arc::new(Semaphore::new(MAX_TUN_TCP_CONNECTIONS));
        let tcp_dns_permits = Arc::new(Semaphore::new(TCP_HIJACK_IN_FLIGHT));

        let loop_res: Result<(), String> = loop {
            tokio::select! {
                accepted = tcp_listener.next() => match accepted {
                    Some((mut stream, src, dst)) => {
                        if dst.port() != 53 {
                            let current_nets = *tun_nets.read();
                            if is_looping_dst(dst.ip(), current_nets) {
                                debug!("tun TCP: dropping non-routable/looping dst {dst} (from {src})");
                                drop(stream);
                                continue;
                            }
                        }
                        let tunnel = tunnel.clone();
                        let tcp_limit = Arc::clone(&tcp_limit);
                        let tcp_dns_permits = Arc::clone(&tcp_dns_permits);
                        tasks.spawn(async move {
                            let Ok(prefix) = sniff_first_payload(&mut stream).await else {
                                return;
                            };
                            let _permit = if dst.port() == 53 {
                                None
                            } else {
                                match tcp_limit.try_acquire_owned() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        warn!(
                                            "Dingo TUN TCP connection cap ({MAX_TUN_TCP_CONNECTIONS}) reached; dropping {src} -> {dst}"
                                        );
                                        return;
                                    }
                                }
                            };
                            dispatch_tcp_flow(tunnel, stream, prefix, src, dst, tcp_dns_permits).await;
                        });
                    }
                    None => break Err("lwIP TCP listener closed".to_string()),
                },
                joined = &mut pump_in => {
                    break Err(pump_err("device->stack", joined));
                }
                joined = &mut pump_out => {
                    break Err(pump_err("stack->device", joined));
                }
            }
        };

        pump_in.abort();
        pump_out.abort();
        if !pump_in.is_finished() {
            let _ = pump_in.await;
        }
        if !pump_out.is_finished() {
            let _ = pump_out.await;
        }
        tasks.shutdown().await;
        drop(tcp_listener);
        loop_res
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

    async fn device_to_stack(
        mut end: PumpEnd<Arc<TunDevice>, SplitSink<NetStack, Vec<u8>>>,
    ) -> io::Result<()> {
        let mut buf = vec![0u8; PACKET_BUF];
        loop {
            let n = end.device.device.recv(&mut buf).await?;
            if n == 0 {
                continue;
            }
            end.half
                .send(buf[..n].to_vec())
                .await
                .map_err(|e| io::Error::other(format!("lwIP ingress closed: {e}")))?;
        }
    }

    async fn stack_to_device(
        mut end: PumpEnd<Arc<TunDevice>, SplitStream<NetStack>>,
    ) -> io::Result<()> {
        while let Some(pkt) = end.half.next().await {
            end.device.device.send(&pkt?).await?;
        }
        Err(io::Error::other("lwIP egress closed"))
    }

    fn pump_err(dir: &str, joined: Result<io::Result<()>, tokio::task::JoinError>) -> String {
        match joined {
            Ok(Ok(())) => format!("TUN {dir} pump exited"),
            Ok(Err(e)) => format!("TUN {dir} pump failed: {e}"),
            Err(e) => format!("TUN {dir} pump panicked: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::DnsMode;
    use meow_dns::Resolver;
    use meow_rules::final_rule::FinalRule;
    use meow_trie::DomainTrie;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn sniff_first_payload_handles_client_first_server_first_and_early_eof() {
        // Client speaks first -> returns initial bytes as prefix.
        let (mut c, mut s) = tokio::io::duplex(256);
        c.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let prefix = sniff_first_payload(&mut s).await.unwrap();
        assert_eq!(prefix, b"GET / HTTP/1.1\r\n");

        // Early EOF before sending payload -> error so connection is dropped.
        let (c2, mut s2) = tokio::io::duplex(256);
        drop(c2);
        assert!(sniff_first_payload(&mut s2).await.is_err());

        // Silent server-first client -> returns empty prefix after window.
        let (_c3, mut s3) = tokio::io::duplex(256);
        let silent = sniff_first_payload(&mut s3).await.unwrap();
        assert!(silent.is_empty());
    }

    #[tokio::test]
    async fn tun_tcp_conn_replays_prefix_before_inner_stream() {
        let (mut client, server) = tokio::io::duplex(256);
        client.write_all(b"-rest").await.unwrap();
        client.shutdown().await.unwrap();

        let mut conn = TunTcpConn {
            prefix: b"prefix".to_vec(),
            pos: 0,
            inner: std::sync::Mutex::new(server),
        };
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"prefix-rest");
    }

    #[tokio::test]
    async fn relay_udp_flow_records_blocked_reject_rule_truthfully() {
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            false,
        ));
        let tunnel = Tunnel::new(resolver);
        let rebuilt = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_routing(
            rebuilt.proxies,
            vec![Box::new(FinalRule::new("REJECT"))],
            rebuilt.dialer_registry,
        );
        let hub = TelemetryHub::new();
        hub.attach_and_spawn_sampler(&tunnel, true);

        let (_tx, rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let key = (
            "198.18.0.1:40000".parse().unwrap(),
            "198.51.100.10:443".parse().unwrap(),
        );
        let res = relay_udp_flow(
            &tunnel,
            &hub,
            rx,
            reply_tx,
            key,
            Arc::new(AtomicU64::new(0)),
        )
        .await;
        assert!(res.unwrap_err().contains("rejected"));

        let status = hub.snapshot_status(&tunnel, true);
        assert_eq!(status.flows.len(), 1);
        assert_eq!(status.flows[0].status, FlowStatus::Blocked);
        assert_eq!(status.flows[0].outbound, "拦截");
        assert_eq!(status.flows[0].latency_ms, None);
    }

    #[test]
    fn evict_udp_lru_evicts_least_recently_active_entry() {
        let mut flows = HashMap::new();
        let mut keepers = Vec::new();
        for i in 0..MAX_UDP_FLOWS {
            let (tx, rx) = mpsc::channel(1);
            keepers.push(rx);
            let k = (
                SocketAddr::from(([198, 18, 0, 1], 10000 + i as u16)),
                SocketAddr::from(([198, 51, 100, 1], 443)),
            );
            flows.insert(
                k,
                UdpFlowEntry {
                    tx,
                    last_activity: Arc::new(AtomicU64::new(i as u64)),
                },
            );
        }
        let oldest = (
            SocketAddr::from(([198, 18, 0, 1], 10000)),
            SocketAddr::from(([198, 51, 100, 1], 443)),
        );
        evict_udp_lru(&mut flows);
        assert_eq!(flows.len(), MAX_UDP_FLOWS - 1);
        assert!(!flows.contains_key(&oldest));
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u32::from(data[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_udp_packet(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);

        let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
        pseudo.extend_from_slice(&src_ip);
        pseudo.extend_from_slice(&dst_ip);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let udp_csum = match internet_checksum(&pseudo) {
            0 => 0xffff,
            c => c,
        };
        pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_udp_packet(
        src_ip: [u8; 16],
        src_port: u16,
        dst_ip: [u8; 16],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + udp_len as usize];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
        pkt[6] = 17; // Next Header = UDP
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(&src_ip);
        pkt[24..40].copy_from_slice(&dst_ip);

        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
        pkt[48..].copy_from_slice(payload);

        let mut pseudo = Vec::with_capacity(40 + udp_len as usize);
        pseudo.extend_from_slice(&src_ip);
        pseudo.extend_from_slice(&dst_ip);
        pseudo.extend_from_slice(&u32::from(udp_len).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&pkt[40..]);
        let udp_csum = match internet_checksum(&pseudo) {
            0 => 0xffff,
            c => c,
        };
        pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lwip_in_memory_hijacks_ipv4_and_ipv6_in_tun_dns_queries() {
        use futures::SinkExt;
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType};
        use std::net::Ipv4Addr;
        use std::str::FromStr;

        use crate::routing::{
            DINGO_TUN_DNS_V4, DINGO_TUN_DNS_V6, DINGO_TUN_IPV4, DINGO_TUN_IPV6,
        };

        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::FakeIp,
            DomainTrie::new(),
            false,
            true,
        );
        let pool = meow_dns::fakeip::Pool::new(
            "28.0.0.0/8".parse().unwrap(),
            Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
        )
        .unwrap();
        resolver.set_fakeip_v4(Arc::new(pool));
        resolver.set_fakeip_skipper(meow_dns::fakeip::Skipper::new(
            &[],
            meow_dns::fakeip::SkipperMode::BlackList,
        ));
        let tunnel = Tunnel::new(Arc::new(resolver));
        let telemetry = TelemetryHub::new();

        let (stack, _tcp_listener, udp_socket) =
            lwip::NetStack::new().expect("create in-memory lwIP NetStack");
        let mut core_done = stack.core_done();
        let (mut stack_sink, mut stack_stream) = stack.split();

        let tun_nets = Arc::new(RwLock::new(TunNets::new(true)));
        let udp_task = tokio::spawn(run_udp_loop(
            tunnel.clone(),
            udp_socket,
            tun_nets,
            telemetry,
        ));

        // 1. Inject raw IPv4+UDP DNS A query to in-TUN peer DNS 198.18.0.2:53.
        let mut q4 = Message::new(0x1122, MessageType::Query, OpCode::Query);
        q4.metadata.recursion_desired = true;
        q4.add_query(Query::query(
            Name::from_str("v4-lwip.example.").unwrap(),
            RecordType::A,
        ));
        let pkt4 = build_ipv4_udp_packet(
            DINGO_TUN_IPV4.addr().octets(),
            53001,
            DINGO_TUN_DNS_V4.octets(),
            53,
            &q4.to_vec().unwrap(),
        );
        stack_sink.send(pkt4).await.expect("inject IPv4 DNS query");

        let egress4 = timeout(Duration::from_secs(5), stack_stream.next())
            .await
            .expect("IPv4 DNS reply timed out")
            .expect("lwIP stream open")
            .expect("IPv4 packet bytes");
        assert_eq!(egress4[0] >> 4, 4, "expected IPv4 reply packet");
        let ihl = ((egress4[0] & 0x0f) as usize) * 4;
        assert_eq!(egress4[9], 17, "expected UDP protocol");
        assert_eq!(&egress4[12..16], &DINGO_TUN_DNS_V4.octets());
        assert_eq!(&egress4[16..20], &DINGO_TUN_IPV4.addr().octets());
        assert_eq!(u16::from_be_bytes([egress4[ihl], egress4[ihl + 1]]), 53);
        assert_eq!(
            u16::from_be_bytes([egress4[ihl + 2], egress4[ihl + 3]]),
            53001
        );
        let resp4 = Message::from_vec(&egress4[ihl + 8..]).expect("valid DNS reply");
        assert_eq!(resp4.metadata.id, 0x1122);
        assert_eq!(resp4.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp4.answers.len(), 1);
        let assigned4 = match &resp4.answers[0].data {
            RData::A(ip) => Ipv4Addr::from(*ip),
            other => panic!("expected Fake-IP A answer, got {other:?}"),
        };
        assert_eq!(assigned4.octets()[0], 28);

        // 2. Inject raw IPv6+UDP DNS A query to in-TUN peer DNS [fd6d:6577::2]:53.
        let mut q6 = Message::new(0x3344, MessageType::Query, OpCode::Query);
        q6.metadata.recursion_desired = true;
        q6.add_query(Query::query(
            Name::from_str("v6-lwip.example.").unwrap(),
            RecordType::A,
        ));
        let pkt6 = build_ipv6_udp_packet(
            DINGO_TUN_IPV6.addr().octets(),
            53002,
            DINGO_TUN_DNS_V6.octets(),
            53,
            &q6.to_vec().unwrap(),
        );
        stack_sink.send(pkt6).await.expect("inject IPv6 DNS query");

        let egress6 = timeout(Duration::from_secs(5), stack_stream.next())
            .await
            .expect("IPv6 DNS reply timed out")
            .expect("lwIP stream open")
            .expect("IPv6 packet bytes");
        assert_eq!(egress6[0] >> 4, 6, "expected IPv6 reply packet");
        assert_eq!(egress6[6], 17, "expected UDP next header");
        assert_eq!(&egress6[8..24], &DINGO_TUN_DNS_V6.octets());
        assert_eq!(&egress6[24..40], &DINGO_TUN_IPV6.addr().octets());
        assert_eq!(u16::from_be_bytes([egress6[40], egress6[41]]), 53);
        assert_eq!(u16::from_be_bytes([egress6[42], egress6[43]]), 53002);
        let resp6 = Message::from_vec(&egress6[48..]).expect("valid IPv6 DNS reply");
        assert_eq!(resp6.metadata.id, 0x3344);
        assert_eq!(resp6.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp6.answers.len(), 1);
        let assigned6 = match &resp6.answers[0].data {
            RData::A(ip) => Ipv4Addr::from(*ip),
            other => panic!("expected Fake-IP A answer over IPv6, got {other:?}"),
        };
        assert_eq!(assigned6.octets()[0], 28);

        // Clean teardown: drop stack halves + TCP listener + UDP loop, verify core_done.
        drop(stack_sink);
        drop(stack_stream);
        drop(_tcp_listener);
        udp_task.abort();
        let _ = udp_task.await;
        timeout(Duration::from_secs(5), core_done.wait_for(|done| *done))
            .await
            .expect("lwIP core_done must signal cleanly after teardown")
            .expect("watch channel");
    }
}
