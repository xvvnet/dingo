//! Platform-independent lwIP userspace TCP/IP stack relay.
//!
//! Extracted from the Windows Wintun engine so Windows and Android share one
//! packet path. A host supplies a [`PacketDevice`] (raw IP packets in/out of a
//! TUN device) and this module:
//! - gates every lwIP generation on the previous core's teardown (lwIP's PCB
//!   lists are process globals, meow-rs #514),
//! - answers UDP `:53` and TCP `:53` in-process via [`crate::dns_hijack`]
//!   (never a host socket, never an OS DNS mutation),
//! - relays every other TCP flow through `meow_tunnel::tcp::handle_tcp` and
//!   every other UDP flow through a bounded, LRU-evicted flow table whose tasks
//!   record truthful outcomes in [`TelemetryHub`],
//! - drops broadcast / multicast / TUN-subnet destinations (anti-loop).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use lwip::NetStack;
use meow_common::conn_notes::ConnNotes;
use meow_common::{ConnType, Metadata, Network, ProxyConn};
use meow_config::flow_detail::{
    AppProtocol, Failure, ObservedStream, Reason, Stage, udp_app_protocol, udp_dial_failure,
    watch_udp_dial,
};
use meow_tunnel::{MatchedRule, PreHandleVerdict, ResolvedTarget, Tunnel, UsingProxy};
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{sleep, timeout};
use tracing::{debug, error, info, warn};

use crate::dns_hijack::{
    self, TCP_HIJACK_IN_FLIGHT, UDP_HIJACK_IN_FLIGHT, UdpReplyMsg, dispatch_udp_dns_query,
};
use crate::routing::{DINGO_TUN_MTU, TunNets, is_looping_dst};
use crate::stats::{
    FlowStatus, TelemetryHub, classify_meow_error, is_blocked_proxy, now_unix_ms_u64, udp_detail,
};

/// Post-handshake sniff window for TCP flows accepted by lwIP (mihomo parity).
const TUN_SNIFF_WINDOW: Duration = Duration::from_millis(200);
const TUN_FIRST_READ: usize = 256;

/// Bounded concurrent TUN TCP flows.
pub const MAX_TUN_TCP_CONNECTIONS: usize = 256;

/// Bounded TUN UDP flow-table entries (LRU eviction on saturation).
const MAX_UDP_FLOWS: usize = 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DATAGRAM_BUF: usize = 65535;
const UDP_FLOW_QUEUE: usize = 64;
const UDP_REPLY_QUEUE: usize = 512;
const UDP_SWEEP_INTERVAL: u32 = 256;

/// Largest IP packet read from / written to a TUN device in one operation.
pub const PACKET_BUF: usize = 65535;

/// Upper bound on a previous lwIP core's teardown, and on waiting for a stack
/// to drain after [`NetstackHandle::shutdown`].
pub const CORE_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on bringing a netstack up (previous-generation gate included).
pub const NETSTACK_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

static UDP_ACTIVITY_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn udp_activity_ms() -> u64 {
    UDP_ACTIVITY_EPOCH.elapsed().as_millis() as u64
}

/// Process-global serialization barrier for lwIP generations (meow-rs #514).
/// `lwip::NetStack` owns process-global C PCB lists, so a successor stack must
/// await the previous core's `core_done` signal before construction.
static PREVIOUS_CORE: tokio::sync::Mutex<Option<watch::Receiver<bool>>> =
    tokio::sync::Mutex::const_new(None);

/// Build one lwIP generation, first waiting for the previous generation's
/// teardown. Must run inside a Tokio runtime (the lwIP core is spawned on it).
pub(crate) async fn new_gated_stack(
    mtu: u16,
) -> Result<
    (
        NetStack,
        lwip::TcpListener,
        Box<lwip::UdpSocket>,
        watch::Receiver<bool>,
    ),
    String,
> {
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
    let (stack, tcp_listener, udp_socket) =
        NetStack::with_mtu(mtu).map_err(|e| format!("failed to initialize lwIP netstack: {e}"))?;
    let core_done = stack.core_done();
    *prev_slot = Some(core_done.clone());
    Ok((stack, tcp_listener, udp_socket, core_done))
}

/// Sniff the client's first payload within [`TUN_SNIFF_WINDOW`].
///
/// - `Ok(bytes)` — client spoke first; replay as prefix.
/// - `Ok(empty)` — silent server-first protocol (SSH/SMTP/etc.); dial with empty prefix.
/// - `Err(_)` — peer closed or reset before sending data; drop before matching/dialing.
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

    // The tunnel keeps appending to notes its inbound opened, so what the client
    // speaks is on record even when the dial fails.
    ConnNotes::scope(tunnel.inner().connection_notes(), async {
        let tcp = ObservedStream::new(tcp, &prefix);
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
    })
    .await;
}

/// Netstack TCP stream paired with its already-sniffed prefix bytes.
/// Wrapping `inner` in `std::sync::Mutex` provides `Sync` (required by `ProxyConn`)
/// for any `Send` stream; each flow is polled exclusively by one task.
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

type UdpFlowKey = (SocketAddr, SocketAddr);

struct UdpFlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_activity: Arc<AtomicU64>,
}

/// Drive lwIP's packet-level UDP socket:
/// 1. Answer all UDP `:53` queries in-process via `dns_hijack` (checked BEFORE
///    `is_looping_dst` so queries to `198.18.0.2:53` / `fd6d:6577::2:53` work).
/// 2. Drop broadcast, multicast, and non-DNS packets targeting the TUN subnet.
/// 3. Maintain a bounded LRU UDP flow table (`MAX_UDP_FLOWS = 1024`) whose flow
///    tasks record truthful outcomes and byte counters in `TelemetryHub`.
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

        let app_protocol = udp_app_protocol(&data);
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
                app_protocol,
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

pub(crate) async fn relay_udp_flow(
    tunnel: &Tunnel,
    telemetry: &Arc<TelemetryHub>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    reply_tx: mpsc::Sender<UdpReplyMsg>,
    key: UdpFlowKey,
    last_activity: Arc<AtomicU64>,
    app_protocol: Option<AppProtocol>,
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
            udp_detail(proxy.as_ref(), &metadata, app_protocol, None).blocked(),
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
            udp_detail(proxy.as_ref(), &metadata, app_protocol, None)
                .failed(Failure::new(Stage::Dns, Reason::DnsFailed)),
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
    let (dialed, notes) = watch_udp_dial(inner.dial_udp(proxy.as_ref(), &metadata)).await;
    let detail = udp_detail(proxy.as_ref(), &metadata, app_protocol, Some(&notes));
    let conn: Arc<dyn meow_common::ProxyPacketConn> = match dialed {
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
                detail.failed(udp_dial_failure(&e, &notes)),
            );
            return Err(format!("dial_udp via {}: {e}", proxy.name()));
        }
    };
    // Drop route snapshot after dial so long-lived flows don't pin old generations.
    drop(_route);

    let flow_guard = telemetry.start_udp_flow(
        tunnel,
        &metadata,
        &rule_name,
        &rule_payload,
        proxy.as_ref(),
        detail,
    );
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
                        flow_handle.fail(&e, false);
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
            () = flush.flushed() => {
                flow_handle.interrupt();
                break Ok(());
            }
            queued = rx.recv() => match queued {
                Some(data) => {
                    let n = data.len() as u64;
                    if let Err(e) = conn.write_packet(&data, &dst_addr).await {
                        flow_guard.handle().fail(&e, true);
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
// Generic TUN packet device + lwIP driver
// ---------------------------------------------------------------------------

/// A TUN device exchanging whole raw IP packets (no packet-info header).
///
/// Implementations are shared by the two pump tasks, so both methods take
/// `&self` and may be awaited concurrently (one reader, one writer).
pub trait PacketDevice: Send + Sync + 'static {
    /// Read one IP packet into `buf`; resolves with its length. Must be
    /// cancel-safe and must not return `Ok(0)` for an idle device.
    fn recv<'a>(&'a self, buf: &'a mut [u8])
    -> impl Future<Output = io::Result<usize>> + Send + 'a;

    /// Write one whole IP packet. A packet the OS rejects as malformed should
    /// be dropped (`Ok`); an `Err` is treated as a dead device and ends the
    /// data channel.
    fn send<'a>(&'a self, packet: &'a [u8]) -> impl Future<Output = io::Result<()>> + Send + 'a;
}

/// Load-bearing field order: `device` drops BEFORE `half`, so the TUN device
/// (and on Windows its routes / on Android its fd) closes BEFORE
/// `lwip::NetStack`'s `core_done` fires.
struct PumpEnd<D, H> {
    device: D,
    half: H,
}

/// Tasks spawned for one netstack generation. Dropping the group (e.g. when the
/// owning future is aborted) aborts everything, so nothing outlives a stop.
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

    fn spawn(&mut self, fut: impl Future<Output = ()> + Send + 'static) {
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

/// What a host needs once the netstack is live.
pub struct NetstackReady {
    /// Flips to `true` once the lwIP core finished its full teardown.
    pub core_done: watch::Receiver<bool>,
    /// Live TUN subnets consulted by the anti-loop filter.
    pub tun_nets: Arc<RwLock<TunNets>>,
}

/// Run one netstack generation over `device` until a pump fails or the future
/// is dropped/aborted. `ready` is invoked exactly once, after the lwIP core,
/// both pumps and the UDP loop are live and before the first flow is accepted.
pub async fn run_netstack<D: PacketDevice>(
    tunnel: Tunnel,
    telemetry: Arc<TelemetryHub>,
    device: Arc<D>,
    ipv6: bool,
    mtu: u16,
    ready: impl FnOnce(NetstackReady),
) -> Result<(), String> {
    // Gate lwIP NetStack construction on any previous generation's teardown.
    let (stack, mut tcp_listener, udp_socket, core_done) = new_gated_stack(mtu).await?;

    let tun_nets = Arc::new(RwLock::new(TunNets::new(ipv6)));
    let (stack_sink, stack_stream) = stack.split();

    let mut pump_in = tokio::spawn(device_to_stack(PumpEnd {
        device: Arc::clone(&device),
        half: stack_sink,
    }));
    let mut pump_out = tokio::spawn(stack_to_device(PumpEnd {
        device,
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

    ready(NetstackReady {
        core_done,
        tun_nets: Arc::clone(&tun_nets),
    });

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

async fn device_to_stack<D: PacketDevice>(
    mut end: PumpEnd<Arc<D>, SplitSink<NetStack, Vec<u8>>>,
) -> io::Result<()> {
    let mut buf = vec![0u8; PACKET_BUF];
    loop {
        let n = end.device.recv(&mut buf).await?;
        if n == 0 {
            continue;
        }
        end.half
            .send(buf[..n].to_vec())
            .await
            .map_err(|e| io::Error::other(format!("lwIP ingress closed: {e}")))?;
    }
}

async fn stack_to_device<D: PacketDevice>(
    mut end: PumpEnd<Arc<D>, SplitStream<NetStack>>,
) -> io::Result<()> {
    while let Some(pkt) = end.half.next().await {
        end.device.send(&pkt?).await?;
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

/// Owner of one running netstack generation started by [`NetstackHandle::spawn`].
pub struct NetstackHandle {
    task: JoinHandle<()>,
    core_done: watch::Receiver<bool>,
    tun_nets: Arc<RwLock<TunNets>>,
    exit: Arc<Mutex<Option<String>>>,
}

impl NetstackHandle {
    /// Start the netstack over `device` and wait until it is live.
    pub async fn spawn<D: PacketDevice>(
        tunnel: Tunnel,
        telemetry: Arc<TelemetryHub>,
        device: Arc<D>,
        ipv6: bool,
    ) -> Result<Self, String> {
        let (ready_tx, ready_rx) = oneshot::channel::<NetstackReady>();
        let exit = Arc::new(Mutex::new(None::<String>));
        let exit_task = Arc::clone(&exit);
        let task = tokio::spawn(async move {
            let res = run_netstack(tunnel, telemetry, device, ipv6, DINGO_TUN_MTU, move |r| {
                let _ = ready_tx.send(r);
            })
            .await;
            if let Err(e) = res {
                error!("Dingo netstack terminated: {e}");
                *exit_task.lock() = Some(e);
            }
        });

        match timeout(NETSTACK_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(ready)) => Ok(Self {
                task,
                core_done: ready.core_done,
                tun_nets: ready.tun_nets,
                exit,
            }),
            Ok(Err(_)) => {
                // `ready` was dropped unused, so `run_netstack` already
                // returned (or panicked); let the task record why instead of
                // aborting it mid-write.
                let _ = task.await;
                Err(exit
                    .lock()
                    .take()
                    .unwrap_or_else(|| "netstack exited before signaling readiness".to_string()))
            }
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(format!(
                    "netstack startup timed out after {}s",
                    NETSTACK_STARTUP_TIMEOUT.as_secs()
                ))
            }
        }
    }

    /// Update the anti-loop subnets after an `ipv6` toggle.
    pub fn set_ipv6(&self, ipv6: bool) {
        *self.tun_nets.write() = TunNets::new(ipv6);
    }

    /// Why the netstack stopped on its own (device error, listener closed), or
    /// `None` while it is healthy.
    pub fn exit_reason(&self) -> Option<String> {
        if let Some(reason) = self.exit.lock().clone() {
            return Some(reason);
        }
        self.task
            .is_finished()
            .then(|| "netstack task ended".to_string())
    }

    /// Abort the netstack and wait (bounded) for the lwIP core's full teardown,
    /// by which point the packet device has been dropped. Returns `false` when
    /// the core had not finished within [`CORE_TEARDOWN_TIMEOUT`].
    pub async fn shutdown(mut self) -> bool {
        self.task.abort();
        let _ = (&mut self.task).await;
        timeout(CORE_TEARDOWN_TIMEOUT, self.core_done.wait_for(|done| *done))
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{DINGO_TUN_DNS_V4, DINGO_TUN_DNS_V6, DINGO_TUN_IPV4, DINGO_TUN_IPV6};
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
            rebuilt.sub_rules,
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
            None,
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lwip_in_memory_hijacks_ipv4_and_ipv6_in_tun_dns_queries() {
        use crate::test_util::{
            build_ipv4_udp_packet, build_ipv6_udp_packet, is_router_solicitation,
        };
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType};
        use std::net::Ipv4Addr;
        use std::str::FromStr;

        let _guard = crate::test_util::ENGINE_TEST_LOCK.lock().await;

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

        let (stack, _tcp_listener, udp_socket, mut core_done) = new_gated_stack(DINGO_TUN_MTU)
            .await
            .expect("create in-memory lwIP NetStack");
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

        let egress4 = loop {
            let packet = timeout(Duration::from_secs(5), stack_stream.next())
                .await
                .expect("IPv4 DNS reply timed out")
                .expect("lwIP stream open")
                .expect("IPv4 packet bytes");
            if !is_router_solicitation(&packet) {
                break packet;
            }
        };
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

        let egress6 = loop {
            let packet = timeout(Duration::from_secs(5), stack_stream.next())
                .await
                .expect("IPv6 DNS reply timed out")
                .expect("lwIP stream open")
                .expect("IPv6 packet bytes");
            if !is_router_solicitation(&packet) {
                break packet;
            }
        };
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
