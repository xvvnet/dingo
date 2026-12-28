//! Android `:vpn` tunnel lifecycle manager (`AndroidHostBridge`).
//!
//! Runs inside the `:vpn` process alongside the single `OperatorManager`. Coordinates
//! `VpnHost.establish`/`protect`/`stop` with `dingo_engine::AndroidEngine`, enforces config
//! expiration via a non-polling watchdog thread, handles IPv6 TUN re-establishment with
//! last-good rollback, handles OS VPN revocation (`onRevoke`) and physical network transitions
//! (`networkChanged`), and returns bounded `HostResponse` snapshots (never logging YAML or
//! payloads, never uploading remote diagnostics).

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dingo_core::host::HostBridge;
use dingo_core::probe::{ProbeRequest, ProbeResult};
use dingo_core::types::{
    ControlErrorKind, DiagnosticConnection, FlowRow, HostAction, HostRequest, HostResourceSource,
    HostResponse, MAX_STATUS_FLOW_BYTES, MAX_STATUS_FLOW_ROWS, TunnelState,
};
use dingo_engine::probe::ProbeHandle;
use zeroize::Zeroizing;

/// Maximum sleep slice for the expiry watchdog while a tunnel with an expiry deadline is active.
const WATCHDOG_MAX_SLEEP_SECS: u64 = 30;
/// How long a probe waits for the engine, inside what `dingo_core::probe` allows over its limits.
const PROBE_ENGINE_WAIT: Duration = Duration::from_millis(500);

/// Clock abstraction for deterministic tests and wall-clock production use.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;

    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Abstract host `VpnService` operations backed by `net.xvv.dingo.vpn.VpnHost` over JNI.
pub trait VpnHostOps: Send + Sync {
    /// Start the foreground VPN service (if needed), build the TUN interface with `ipv6`, and
    /// return the detached TUN descriptor owned by Rust.
    fn establish(&self, ipv6: bool) -> Result<OwnedFd, String>;

    /// Exempt one outbound socket fd from the VPN so it reaches the physical network.
    fn protect(&self, fd: i32) -> bool;

    /// Tear down the foreground VPN service (called after closing the TUN fd).
    fn stop(&self);
}

/// Abstract running engine handle matching `dingo_engine::AndroidEngine`.
pub trait TunnelEngine: Send {
    fn traffic(&self) -> Option<dingo_engine::stats::Traffic>;
    fn probe_handle(&self) -> Option<ProbeHandle>;
    fn reload(&mut self, yaml: &str) -> Result<(), String>;
    fn set_diagnostics(&mut self, enabled: bool);
    fn status(&mut self) -> Result<serde_json::Value, String>;
    fn network_changed(&mut self);
    fn data_channel_error(&self) -> Option<String>;
    fn stop(&mut self) -> Result<(), String>;
}

/// Factory creating and validating `TunnelEngine` instances.
pub trait TunnelEngineFactory: Send + Sync {
    type Engine: TunnelEngine;

    fn inspect_ipv6(&self, yaml: &str) -> Result<bool, String>;

    fn start(
        &self,
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: Arc<dyn Fn(i32) -> bool + Send + Sync>,
    ) -> Result<Self::Engine, String>;

    /// Select where the engine's next resource download comes from; `None` forgets it.
    fn set_resource_source(&self, source: Option<&HostResourceSource>) -> Result<(), String> {
        let Some(source) = source else {
            dingo_engine::resource::clear();
            return Ok(());
        };
        dingo_engine::resource::configure(
            source.source.as_str(),
            source.server_url.as_deref(),
            source.token.as_deref(),
        )
    }
}

/// Production adapter wrapping `dingo_engine::AndroidEngine`.
pub struct RealAndroidEngine(dingo_engine::AndroidEngine);

impl TunnelEngine for RealAndroidEngine {
    fn traffic(&self) -> Option<dingo_engine::stats::Traffic> {
        self.0.traffic()
    }

    fn probe_handle(&self) -> Option<ProbeHandle> {
        self.0.probe_handle()
    }

    fn reload(&mut self, yaml: &str) -> Result<(), String> {
        self.0.reload(yaml)
    }

    fn set_diagnostics(&mut self, enabled: bool) {
        self.0.set_diagnostics(enabled);
    }

    fn status(&mut self) -> Result<serde_json::Value, String> {
        self.0.status()
    }

    fn network_changed(&mut self) {
        self.0.network_changed();
    }

    fn data_channel_error(&self) -> Option<String> {
        self.0.data_channel_error()
    }

    fn stop(&mut self) -> Result<(), String> {
        self.0.stop()
    }
}

pub struct RealAndroidEngineFactory;

impl TunnelEngineFactory for RealAndroidEngineFactory {
    type Engine = RealAndroidEngine;

    fn inspect_ipv6(&self, yaml: &str) -> Result<bool, String> {
        dingo_engine::AndroidEngine::inspect_config(yaml).map(|info| info.ipv6)
    }

    fn start(
        &self,
        yaml: &str,
        tun: OwnedFd,
        home: &Path,
        protect: Arc<dyn Fn(i32) -> bool + Send + Sync>,
    ) -> Result<Self::Engine, String> {
        dingo_engine::AndroidEngine::start(yaml, tun, home, protect).map(RealAndroidEngine)
    }
}

/// Run a blocking engine lifecycle call (`start`/`stop`) off any Tokio runtime context.
///
/// `dingo_engine::AndroidEngine::{start,stop}` creates/drops an internal Tokio runtime and refuses
/// to run inside an existing Tokio runtime context (including `tokio::task::spawn_blocking`, which
/// `dingo-core`'s realtime WebSocket worker uses for `session.revoked` and `config.updated`).
fn run_off_tokio<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    if tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    thread::scope(|scope| {
        scope
            .spawn(f)
            .join()
            .expect("android engine helper thread panicked")
    })
}

#[derive(Debug, Default, Clone, Copy)]
struct TrafficAccumulator {
    base_uploaded: u64,
    base_downloaded: u64,
    last_engine_uploaded: u64,
    last_engine_downloaded: u64,
}

impl TrafficAccumulator {
    fn reset(&mut self) {
        self.base_uploaded = 0;
        self.base_downloaded = 0;
        self.last_engine_uploaded = 0;
        self.last_engine_downloaded = 0;
    }

    fn observe(&mut self, engine_up: u64, engine_down: u64) -> (u64, u64) {
        if engine_up < self.last_engine_uploaded {
            self.base_uploaded = self.base_uploaded.saturating_add(self.last_engine_uploaded);
        }
        if engine_down < self.last_engine_downloaded {
            self.base_downloaded = self
                .base_downloaded
                .saturating_add(self.last_engine_downloaded);
        }
        self.last_engine_uploaded = engine_up;
        self.last_engine_downloaded = engine_down;
        self.totals()
    }

    fn rollover_for_restart(&mut self) {
        self.base_uploaded = self.base_uploaded.saturating_add(self.last_engine_uploaded);
        self.base_downloaded = self
            .base_downloaded
            .saturating_add(self.last_engine_downloaded);
        self.last_engine_uploaded = 0;
        self.last_engine_downloaded = 0;
    }

    fn totals(&self) -> (u64, u64) {
        (
            self.base_uploaded.saturating_add(self.last_engine_uploaded),
            self.base_downloaded
                .saturating_add(self.last_engine_downloaded),
        )
    }
}

struct LifecycleMeta {
    state: TunnelState,
    reloading: bool,
    pending_revision: u64,
    revision: u64,
    connected_at_ms: Option<u64>,
    expires_at_secs: Option<u64>,
    ipv6: bool,
    last_good_yaml: Option<Zeroizing<String>>,
    last_error: Option<String>,
    traffic: TrafficAccumulator,
    session_gen: u64,
}

impl Default for LifecycleMeta {
    fn default() -> Self {
        Self {
            state: TunnelState::Disconnected,
            reloading: false,
            pending_revision: 0,
            revision: 0,
            connected_at_ms: None,
            expires_at_secs: None,
            ipv6: false,
            last_good_yaml: None,
            last_error: None,
            traffic: TrafficAccumulator::default(),
            session_gen: 0,
        }
    }
}

impl LifecycleMeta {
    fn clear_session(&mut self, next_state: TunnelState, error: Option<String>) {
        self.state = next_state;
        self.reloading = false;
        self.pending_revision = 0;
        self.revision = 0;
        self.connected_at_ms = None;
        self.expires_at_secs = None;
        self.ipv6 = false;
        self.last_good_yaml = None;
        // The login token must not outlive the session it was sent for.
        dingo_engine::resource::clear();
        self.last_error = error;
        self.traffic.reset();
        self.session_gen = self.session_gen.wrapping_add(1);
    }
}

struct WatchdogSignal {
    mu: Mutex<u64>,
    cv: Condvar,
}

impl WatchdogSignal {
    fn new() -> Self {
        Self {
            mu: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn wake(&self) {
        if let Ok(mut seq) = self.mu.lock() {
            *seq = seq.wrapping_add(1);
            self.cv.notify_all();
        }
    }

    fn wait(&self, seen_seq: u64, shutting_down: &AtomicBool, timeout: Option<Duration>) {
        let Ok(seq) = self.mu.lock() else {
            return;
        };
        if *seq != seen_seq || shutting_down.load(Ordering::Acquire) {
            return;
        }
        match timeout {
            Some(dur) => {
                let _ = self.cv.wait_timeout(seq, dur);
            }
            None => {
                drop(self.cv.wait(seq));
            }
        }
    }
}

pub type ExternalTeardownHook = Arc<dyn Fn() + Send + Sync>;

/// Production `HostBridge` for Android `:vpn`.
pub struct AndroidTunnelManager<F: TunnelEngineFactory, H: VpnHostOps, C: Clock> {
    factory: F,
    host: Arc<H>,
    clock: C,
    home_dir: PathBuf,
    op_lock: Mutex<()>,
    engine: Mutex<Option<F::Engine>>,
    meta: Mutex<LifecycleMeta>,
    watchdog: WatchdogSignal,
    watchdog_started: AtomicBool,
    shutting_down: AtomicBool,
    on_external_teardown: Mutex<Option<ExternalTeardownHook>>,
}

impl<F, H, C> Drop for AndroidTunnelManager<F, H, C>
where
    F: TunnelEngineFactory,
    H: VpnHostOps,
    C: Clock,
{
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::Release);
        self.watchdog.wake();
    }
}

impl<F, H, C> AndroidTunnelManager<F, H, C>
where
    F: TunnelEngineFactory + 'static,
    H: VpnHostOps + 'static,
    C: Clock + 'static,
{
    pub fn new(factory: F, host: Arc<H>, clock: C, home_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            factory,
            host,
            clock,
            home_dir,
            op_lock: Mutex::new(()),
            engine: Mutex::new(None),
            meta: Mutex::new(LifecycleMeta::default()),
            watchdog: WatchdogSignal::new(),
            watchdog_started: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            on_external_teardown: Mutex::new(None),
        })
    }

    pub fn set_external_teardown_hook(&self, hook: ExternalTeardownHook) {
        if let Ok(mut slot) = self.on_external_teardown.lock() {
            *slot = Some(hook);
        }
    }

    fn notify_external_teardown(&self) {
        let hook = self
            .on_external_teardown
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(hook) = hook {
            let _ = thread::Builder::new()
                .name("dingo-reconcile".to_owned())
                .spawn(move || hook());
        }
    }

    /// Spawn the single background expiry watchdog thread (idempotent).
    pub fn start_watchdog(self: &Arc<Self>) {
        if self.shutting_down.load(Ordering::Acquire)
            || self.watchdog_started.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let mgr = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("dingo-expiry".to_owned())
            .spawn(move || mgr.watchdog_loop());
    }

    fn watchdog_loop(&self) {
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let seen_seq = self.watchdog.mu.lock().map(|g| *g).unwrap_or(0);
            let active_exp = self.meta.lock().ok().and_then(|m| {
                (m.state == TunnelState::Connected)
                    .then_some(m.expires_at_secs)
                    .flatten()
            });

            let timeout = match active_exp {
                Some(exp) => {
                    let now = self.clock.now_secs();
                    if now >= exp {
                        self.expire_if_due();
                        continue;
                    }
                    Some(Duration::from_secs(
                        (exp - now).clamp(1, WATCHDOG_MAX_SLEEP_SECS),
                    ))
                }
                None => None,
            };

            self.watchdog.wait(seen_seq, &self.shutting_down, timeout);
        }
    }

    fn protect_callback(&self) -> Arc<dyn Fn(i32) -> bool + Send + Sync> {
        let host = Arc::clone(&self.host);
        Arc::new(move |fd: i32| host.protect(fd))
    }

    fn stop_engine_instance(mut engine: F::Engine) {
        let _ = run_off_tokio(move || engine.stop());
    }

    fn stop_current_engine_locked(&self) {
        let existing = self.engine.lock().ok().and_then(|mut g| g.take());
        if let Some(eng) = existing {
            Self::stop_engine_instance(eng);
        }
    }

    /// Handle physical default-network changes (`Native.networkChanged`).
    pub fn network_changed(&self) {
        if let Ok(mut slot) = self.engine.lock()
            && let Some(engine) = slot.as_mut()
        {
            engine.network_changed();
        }
    }

    /// Handle Android OS VPN revocation (`Native.revoke` from `VpnService.onRevoke`).
    ///
    /// Check the generation under the same lock that serializes establish and disconnect.
    /// A queued revoke must never tear down a replacement TUN or undo an explicit stop.
    pub fn handle_os_revoke(&self, is_current: impl FnOnce() -> bool) {
        let Ok(_op) = self.op_lock.lock() else {
            return;
        };
        if !is_current()
            || self
                .meta
                .lock()
                .is_ok_and(|m| m.state == TunnelState::Disconnected)
        {
            return;
        }
        self.stop_current_engine_locked();
        self.host.stop();
        if let Ok(mut meta) = self.meta.lock() {
            meta.clear_session(
                TunnelState::Disconnected,
                Some("VPN connection was revoked by the system.".to_owned()),
            );
        }
        self.watchdog.wake();
        self.notify_external_teardown();
    }

    /// Compact `HostResponse` snapshot for the foreground VPN notification (`Native.status`).
    ///
    /// Never blocks on `op_lock` and always omits live `flows` and `connections` rows.
    pub fn notification_status(&self) -> HostResponse {
        self.query_status(None, None, None)
    }

    fn expire_if_due(&self) -> bool {
        let Ok(_op) = self.op_lock.lock() else {
            return false;
        };
        let is_due = self.meta.lock().ok().is_some_and(|m| {
            m.state == TunnelState::Connected
                && m.expires_at_secs
                    .is_some_and(|exp| self.clock.now_secs() >= exp)
        });
        if !is_due {
            return false;
        }
        self.stop_current_engine_locked();
        self.host.stop();
        if let Ok(mut meta) = self.meta.lock() {
            meta.clear_session(
                TunnelState::Error,
                Some("VPN configuration expired. Please reconnect to renew.".to_owned()),
            );
        }
        self.watchdog.wake();
        self.notify_external_teardown();
        true
    }

    // Sample without draining flows or advancing the status/reload accounting baseline.
    fn read_traffic(&self) -> Option<HostResponse> {
        let meta = self.meta.try_lock().ok()?;
        if meta.state != TunnelState::Connected
            || meta.reloading
            || meta
                .expires_at_secs
                .is_some_and(|expires| self.clock.now_secs() >= expires)
        {
            return None;
        }
        let sample = self.engine.try_lock().ok()?.as_ref()?.traffic()?;
        let mut counters = meta.traffic;
        let (uploaded, downloaded) = counters.observe(sample.uploaded, sample.downloaded);
        Some(HostResponse {
            sampled_at: Some(sample.sampled_at),
            state: TunnelState::Connected,
            uploaded,
            downloaded,
            connected_at: meta.connected_at_ms,
            ..HostResponse::default()
        })
    }

    /// Runs for up to `dingo_engine::probe::MAX_PROBE_TIME` on the caller's thread, holding no
    /// lock meanwhile: the tunnel can still be changed, and stopping the engine ends the probe.
    fn handle_probe(&self, request: Option<&ProbeRequest>) -> HostResponse {
        match self.run_probe(request) {
            Ok(result) => HostResponse {
                state: TunnelState::Connected,
                probe_result: Some(result),
                partial: true,
                ..HostResponse::default()
            },
            Err(error) => HostResponse::error(error),
        }
    }

    fn run_probe(&self, request: Option<&ProbeRequest>) -> Result<ProbeResult, &'static str> {
        // The engine crate has its own copy of the wire types.
        let request = serde_json::to_vec(request.ok_or("failed")?).map_err(|_| "failed")?;
        let request = dingo_engine::probe::ProbeRequest::parse(&request)?;
        let (handle, revision) = self.probe_target()?;
        let result = handle.run(request, revision)?;
        serde_json::to_value(result)
            .and_then(serde_json::from_value)
            .map_err(|_| "failed")
    }

    /// The running engine and its revision. A status read holds the engine for a moment, which is
    /// not the `busy` of a running probe, so wait for it without holding any lock.
    fn probe_target(&self) -> Result<(ProbeHandle, u64), &'static str> {
        let deadline = Instant::now() + PROBE_ENGINE_WAIT;
        loop {
            if let Some(target) = self.try_probe_target()? {
                return Ok(target);
            }
            if Instant::now() >= deadline {
                return Err("busy");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// `None` while something else holds the engine.
    fn try_probe_target(&self) -> Result<Option<(ProbeHandle, u64)>, &'static str> {
        let meta = self.meta.lock().map_err(|_| "failed")?;
        let expired = meta
            .expires_at_secs
            .is_some_and(|expires| self.clock.now_secs() >= expires);
        if meta.state != TunnelState::Connected || expired {
            return Err("inactive");
        }
        if meta.reloading {
            return Err("busy");
        }
        let engine = match self.engine.try_lock() {
            Ok(engine) => engine,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err("failed"),
        };
        let handle = engine.as_ref().and_then(TunnelEngine::probe_handle);
        Ok(Some((handle.ok_or("inactive")?, meta.revision)))
    }

    fn query_status(
        &self,
        req_revision: Option<u64>,
        req_expires_at: Option<u64>,
        diagnostics: Option<bool>,
    ) -> HostResponse {
        let now_secs = self.clock.now_secs();
        let mut wake_needed = false;

        let (state, reloading, connected_at, revision, cached_up, cached_down, should_expire) = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            match meta.state {
                TunnelState::Disconnected => {
                    // Losing VPN permission ends the tunnel, not the account session.
                    return HostResponse {
                        error: meta.last_error.clone(),
                        error_kind: meta.last_error.as_ref().map(|_| ControlErrorKind::Engine),
                        ..HostResponse::default()
                    };
                }
                TunnelState::Error => {
                    let msg = meta
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "Tunnel engine error".to_owned());
                    return HostResponse::error(msg);
                }
                TunnelState::Connecting => {
                    return HostResponse {
                        state: TunnelState::Connecting,
                        revision: meta.pending_revision,
                        ..HostResponse::default()
                    };
                }
                TunnelState::Disconnecting => {
                    let (up, down) = meta.traffic.totals();
                    return HostResponse {
                        state: TunnelState::Disconnecting,
                        uploaded: up,
                        downloaded: down,
                        connected_at: meta.connected_at_ms,
                        revision: meta.revision,
                        ..HostResponse::default()
                    };
                }
                TunnelState::Connected => {
                    if let (Some(r), Some(new_exp)) = (req_revision, req_expires_at)
                        && r == meta.revision
                        && new_exp > now_secs
                        && meta
                            .expires_at_secs
                            .is_none_or(|existing| new_exp > existing)
                    {
                        meta.expires_at_secs = Some(new_exp);
                        wake_needed = true;
                    }
                    let expired = meta.expires_at_secs.is_some_and(|exp| now_secs >= exp);
                    let (up, down) = meta.traffic.totals();
                    (
                        meta.state,
                        meta.reloading,
                        meta.connected_at_ms,
                        meta.revision,
                        up,
                        down,
                        expired,
                    )
                }
            }
        };

        if wake_needed {
            self.watchdog.wake();
        }

        if should_expire {
            self.expire_if_due();
            let err = self
                .meta
                .lock()
                .ok()
                .and_then(|m| m.last_error.clone())
                .unwrap_or_else(|| {
                    "VPN configuration expired. Please reconnect to renew.".to_owned()
                });
            return HostResponse::error(err);
        }

        if state != TunnelState::Connected {
            return HostResponse::default();
        }

        // Only service status calls may drain the engine. Notification reads must leave
        // completed samples and local flow events for the authenticated controller.
        if diagnostics.is_none()
            && let Some(sample) = self.read_traffic()
        {
            return HostResponse { revision, ..sample };
        }
        if reloading || diagnostics.is_none() {
            return HostResponse {
                state: TunnelState::Connected,
                uploaded: cached_up,
                downloaded: cached_down,
                connected_at,
                revision,
                partial: true,
                ..HostResponse::default()
            };
        }

        let mut teardown = None;
        let engine_poll = {
            let Ok(mut slot) = self.engine.try_lock() else {
                return HostResponse {
                    state: TunnelState::Connected,
                    uploaded: cached_up,
                    downloaded: cached_down,
                    connected_at,
                    revision,
                    partial: true,
                    ..HostResponse::default()
                };
            };
            slot.as_mut().map(|eng| {
                eng.set_diagnostics(diagnostics.unwrap_or_default());
                let status = eng.status();
                let reason = eng.data_channel_error();
                if status.is_err() && reason.is_some() {
                    // Reserve teardown before releasing this engine. Never stop a replacement
                    // TUN for an old poll, or block on an operation waiting for the engine.
                    teardown = self.op_lock.try_lock().ok();
                }
                (status, reason)
            })
        };

        match engine_poll {
            None => {
                let Ok(meta) = self.meta.lock() else {
                    return HostResponse::default();
                };
                match meta.state {
                    TunnelState::Error => HostResponse::error(
                        meta.last_error
                            .clone()
                            .unwrap_or_else(|| "Tunnel engine error".to_owned()),
                    ),
                    TunnelState::Disconnecting => {
                        let (up, down) = meta.traffic.totals();
                        HostResponse {
                            state: TunnelState::Disconnecting,
                            uploaded: up,
                            downloaded: down,
                            connected_at: meta.connected_at_ms,
                            revision: meta.revision,
                            ..HostResponse::default()
                        }
                    }
                    _ => HostResponse::default(),
                }
            }
            Some((Ok(val), _)) => {
                let parsed = parse_engine_telemetry(val, diagnostics == Some(true));
                let (up, down, live_conn_at, live_rev) = match self.meta.lock() {
                    Ok(mut meta) => {
                        if meta.state != TunnelState::Connected {
                            return HostResponse::default();
                        }
                        let (u, d) = meta.traffic.observe(parsed.uploaded, parsed.downloaded);
                        (u, d, meta.connected_at_ms, meta.revision)
                    }
                    Err(_) => (parsed.uploaded, parsed.downloaded, connected_at, revision),
                };
                HostResponse {
                    state: TunnelState::Connected,
                    uploaded: up,
                    downloaded: down,
                    connected_at: live_conn_at,
                    error: None,
                    revision: live_rev,
                    connections: parsed.connections,
                    active_tcp: parsed.active_tcp,
                    flows: parsed.flows,
                    partial: parsed.partial,
                    ..HostResponse::default()
                }
            }
            Some((Err(_), Some(dead_reason))) => {
                // TUN data channel died (e.g. OS tore down the interface before onRevoke arrived).
                if let Some(_op) = teardown {
                    self.stop_current_engine_locked();
                    self.host.stop();
                    if let Ok(mut meta) = self.meta.lock()
                        && meta.state == TunnelState::Connected
                    {
                        meta.clear_session(
                            TunnelState::Error,
                            Some(format!("VPN tunnel closed unexpectedly: {dead_reason}")),
                        );
                    }
                    self.watchdog.wake();
                }
                HostResponse::error(format!("VPN tunnel closed unexpectedly: {dead_reason}"))
            }
            Some((Err(_), None)) => HostResponse {
                state: TunnelState::Connected,
                uploaded: cached_up,
                downloaded: cached_down,
                connected_at,
                revision,
                partial: true,
                ..HostResponse::default()
            },
        }
    }

    fn handle_connect(
        &self,
        yaml: Zeroizing<String>,
        revision: u64,
        expires_at: Option<u64>,
        diagnostics: bool,
        resource_source: Option<&HostResourceSource>,
    ) -> HostResponse {
        if yaml.trim().is_empty() || revision == 0 {
            return HostResponse::error("Invalid tunnel configuration.");
        }
        if let Some(exp) = expires_at
            && exp <= self.clock.now_secs()
        {
            return HostResponse::error("VPN configuration has expired.");
        }

        // Validate YAML and inspect IPv6 BEFORE touching VpnHost.establish().
        let ipv6 = match self.factory.inspect_ipv6(&yaml) {
            Ok(v) => v,
            Err(err) => return HostResponse::error(err),
        };

        let Ok(_op) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        if let Some(exp) = expires_at
            && exp <= self.clock.now_secs()
        {
            return HostResponse::error("VPN configuration has expired.");
        }

        if let Err(err) = self.factory.set_resource_source(resource_source) {
            return self.connected_or_error(err);
        }

        let already_connected = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if meta.state == TunnelState::Connected {
                true
            } else {
                meta.state = TunnelState::Connecting;
                meta.reloading = false;
                meta.pending_revision = revision;
                meta.last_error = None;
                false
            }
        };

        if already_connected {
            return self.reload_locked(yaml, revision, expires_at, ipv6, diagnostics);
        }

        let tun_fd = match self.host.establish(ipv6) {
            Ok(fd) => fd,
            Err(err) => {
                if let Ok(mut meta) = self.meta.lock() {
                    meta.clear_session(TunnelState::Error, Some(err.clone()));
                }
                self.watchdog.wake();
                return HostResponse::error(err);
            }
        };

        let protect = self.protect_callback();
        let home = self.home_dir.clone();
        let factory = &self.factory;
        let yaml_ref: &str = &yaml;
        let mut engine = match run_off_tokio(|| factory.start(yaml_ref, tun_fd, &home, protect)) {
            Ok(eng) => eng,
            Err(err) => {
                self.host.stop();
                if let Ok(mut meta) = self.meta.lock() {
                    meta.clear_session(TunnelState::Error, Some(err.clone()));
                }
                self.watchdog.wake();
                return HostResponse::error(err);
            }
        };

        if let Some(exp) = expires_at
            && self.clock.now_secs() >= exp
        {
            Self::stop_engine_instance(engine);
            self.host.stop();
            let msg = "VPN configuration has expired.".to_owned();
            if let Ok(mut meta) = self.meta.lock() {
                meta.clear_session(TunnelState::Error, Some(msg.clone()));
            }
            self.watchdog.wake();
            return HostResponse::error(msg);
        }

        let connected_at_ms = self.clock.now_ms().max(1);
        {
            let Ok(mut slot) = self.engine.lock() else {
                Self::stop_engine_instance(engine);
                self.host.stop();
                return HostResponse::error("Dingo service engine lock failed.");
            };
            engine.set_diagnostics(diagnostics);
            *slot = Some(engine);
        }
        {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            meta.state = TunnelState::Connected;
            meta.reloading = false;
            meta.pending_revision = 0;
            meta.revision = revision;
            meta.connected_at_ms = Some(connected_at_ms);
            meta.expires_at_secs = expires_at;
            meta.ipv6 = ipv6;
            meta.last_good_yaml = Some(yaml);
            meta.last_error = None;
            meta.traffic.reset();
            meta.session_gen = meta.session_gen.wrapping_add(1);
        }
        self.watchdog.wake();

        HostResponse {
            state: TunnelState::Connected,
            connected_at: Some(connected_at_ms),
            revision,
            ..HostResponse::default()
        }
    }

    fn handle_reload(
        &self,
        yaml: Zeroizing<String>,
        revision: u64,
        expires_at: Option<u64>,
        diagnostics: bool,
        resource_source: Option<&HostResourceSource>,
    ) -> HostResponse {
        if yaml.trim().is_empty() || revision == 0 {
            return HostResponse::error("Invalid tunnel configuration.");
        }
        if let Some(exp) = expires_at
            && exp <= self.clock.now_secs()
        {
            return HostResponse::error("VPN configuration has expired.");
        }
        let new_ipv6 = match self.factory.inspect_ipv6(&yaml) {
            Ok(v) => v,
            Err(err) => return HostResponse::error(err),
        };

        let Ok(_op) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        let is_connected = self
            .meta
            .lock()
            .ok()
            .is_some_and(|m| m.state == TunnelState::Connected);
        if !is_connected {
            return HostResponse {
                state: TunnelState::Disconnected,
                error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                ..HostResponse::default()
            };
        }

        if let Err(err) = self.factory.set_resource_source(resource_source) {
            return self.connected_or_error(err);
        }
        self.reload_locked(yaml, revision, expires_at, new_ipv6, diagnostics)
    }

    /// Report `error` without hiding a tunnel that keeps running.
    fn connected_or_error(&self, error: String) -> HostResponse {
        let status = self.query_status(None, None, None);
        if status.state != TunnelState::Connected {
            return HostResponse::error(error);
        }
        HostResponse {
            error: Some(error),
            ..status
        }
    }

    /// Apply a changed setting or login token to the running engine. Without one there is nothing
    /// to update: the next connect carries it.
    fn update_resource_source(&self, source: &HostResourceSource) -> Result<(), String> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| "Dingo service operation lock failed.".to_owned())?;
        let connected = self
            .meta
            .lock()
            .is_ok_and(|m| m.state == TunnelState::Connected);
        if connected {
            self.factory.set_resource_source(Some(source))?;
        }
        Ok(())
    }

    fn reload_locked(
        &self,
        yaml: Zeroizing<String>,
        revision: u64,
        expires_at: Option<u64>,
        new_ipv6: bool,
        diagnostics: bool,
    ) -> HostResponse {
        let (old_ipv6, old_rev, old_connected_at, old_yaml) = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if meta.state != TunnelState::Connected {
                return HostResponse {
                    state: TunnelState::Disconnected,
                    error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                    ..HostResponse::default()
                };
            }
            meta.reloading = true;
            (
                meta.ipv6,
                meta.revision,
                meta.connected_at_ms,
                meta.last_good_yaml.clone(),
            )
        };

        // Fast path: IPv6 setting unchanged -> hot-reload the running engine without dropping TUN.
        if new_ipv6 == old_ipv6 {
            let reload_res = {
                let Ok(mut slot) = self.engine.lock() else {
                    if let Ok(mut meta) = self.meta.lock() {
                        meta.reloading = false;
                    }
                    return HostResponse::error("Dingo service engine lock failed.");
                };
                match slot.as_mut() {
                    Some(engine) => {
                        engine.set_diagnostics(diagnostics);
                        engine.reload(&yaml)
                    }
                    None => Err("Cannot reload: VPN tunnel is not connected.".to_owned()),
                }
            };

            return match reload_res {
                Ok(()) => {
                    let (up, down) = match self.meta.lock() {
                        Ok(mut meta) => {
                            meta.reloading = false;
                            meta.revision = revision;
                            meta.expires_at_secs = expires_at;
                            meta.last_good_yaml = Some(yaml);
                            meta.last_error = None;
                            meta.traffic.totals()
                        }
                        Err(_) => (0, 0),
                    };
                    self.watchdog.wake();
                    HostResponse {
                        state: TunnelState::Connected,
                        uploaded: up,
                        downloaded: down,
                        connected_at: old_connected_at,
                        revision,
                        ..HostResponse::default()
                    }
                }
                Err(err) => {
                    let (up, down) = match self.meta.lock() {
                        Ok(mut meta) => {
                            meta.reloading = false;
                            meta.traffic.totals()
                        }
                        Err(_) => (0, 0),
                    };
                    HostResponse {
                        state: TunnelState::Connected,
                        uploaded: up,
                        downloaded: down,
                        connected_at: old_connected_at,
                        error: Some(err),
                        revision: old_rev,
                        ..HostResponse::default()
                    }
                }
            };
        }

        // IPv6 toggled: per contract, stop the current engine (closing old TUN fd), re-establish
        // VpnService with the new IPv6 setting, and start a fresh engine. Roll back to last-good
        // YAML if re-establishment or start fails.
        if let Ok(mut meta) = self.meta.lock() {
            meta.traffic.rollover_for_restart();
        }
        self.stop_current_engine_locked();

        let restart_res: Result<F::Engine, String> = (|| {
            let new_fd = self.host.establish(new_ipv6)?;
            let protect = self.protect_callback();
            let home = self.home_dir.clone();
            let factory = &self.factory;
            let yaml_ref: &str = &yaml;
            run_off_tokio(|| factory.start(yaml_ref, new_fd, &home, protect))
        })();

        match restart_res {
            Ok(mut new_engine) => {
                new_engine.set_diagnostics(diagnostics);
                if let Ok(mut slot) = self.engine.lock() {
                    *slot = Some(new_engine);
                }
                let (up, down) = match self.meta.lock() {
                    Ok(mut meta) => {
                        meta.reloading = false;
                        meta.revision = revision;
                        meta.expires_at_secs = expires_at;
                        meta.ipv6 = new_ipv6;
                        meta.last_good_yaml = Some(yaml);
                        meta.last_error = None;
                        meta.traffic.totals()
                    }
                    Err(_) => (0, 0),
                };
                self.watchdog.wake();
                HostResponse {
                    state: TunnelState::Connected,
                    uploaded: up,
                    downloaded: down,
                    connected_at: old_connected_at,
                    revision,
                    ..HostResponse::default()
                }
            }
            Err(err) => {
                // Attempt rollback to the last known good config + old IPv6 setting.
                if let Some(prev_yaml) = old_yaml {
                    let rollback_res: Result<F::Engine, String> = (|| {
                        let old_fd = self.host.establish(old_ipv6)?;
                        let protect = self.protect_callback();
                        let home = self.home_dir.clone();
                        let factory = &self.factory;
                        let prev_ref: &str = &prev_yaml;
                        run_off_tokio(|| factory.start(prev_ref, old_fd, &home, protect))
                    })();
                    if let Ok(mut restored_engine) = rollback_res {
                        restored_engine.set_diagnostics(diagnostics);
                        if let Ok(mut slot) = self.engine.lock() {
                            *slot = Some(restored_engine);
                        }
                        let (up, down) = match self.meta.lock() {
                            Ok(mut meta) => {
                                meta.reloading = false;
                                meta.traffic.totals()
                            }
                            Err(_) => (0, 0),
                        };
                        return HostResponse {
                            state: TunnelState::Connected,
                            uploaded: up,
                            downloaded: down,
                            connected_at: old_connected_at,
                            error: Some(err),
                            revision: old_rev,
                            ..HostResponse::default()
                        };
                    }
                }

                // Rollback unavailable or failed: tear down cleanly so no dangling VPN remains.
                self.host.stop();
                if let Ok(mut meta) = self.meta.lock() {
                    meta.clear_session(TunnelState::Error, Some(err.clone()));
                }
                self.watchdog.wake();
                HostResponse::error(err)
            }
        }
    }

    fn handle_disconnect(&self) -> HostResponse {
        let Ok(_op) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        if let Ok(mut meta) = self.meta.lock()
            && meta.state == TunnelState::Connected
        {
            meta.state = TunnelState::Disconnecting;
        }

        self.stop_current_engine_locked();
        self.host.stop();

        if let Ok(mut meta) = self.meta.lock() {
            meta.clear_session(TunnelState::Disconnected, None);
        }
        self.watchdog.wake();
        HostResponse::default()
    }
}

impl<F, H, C> HostBridge for AndroidTunnelManager<F, H, C>
where
    F: TunnelEngineFactory + 'static,
    H: VpnHostOps + 'static,
    C: Clock + 'static,
{
    fn request(&self, req: &HostRequest) -> HostResponse {
        let diagnostics = req.diagnostics.unwrap_or_default();
        let mut resp = match req.action {
            HostAction::Traffic => self.read_traffic().unwrap_or_default(),
            HostAction::Status => {
                let updated = req
                    .resource_source
                    .as_ref()
                    .map_or(Ok(()), |source| self.update_resource_source(source));
                match updated {
                    Ok(()) => self.query_status(req.revision, req.expires_at, Some(diagnostics)),
                    Err(err) => self.connected_or_error(err),
                }
            }
            HostAction::Connect => {
                let yaml = Zeroizing::new(req.yaml.clone().unwrap_or_default());
                let revision = req.revision.unwrap_or(0);
                self.handle_connect(
                    yaml,
                    revision,
                    req.expires_at,
                    diagnostics,
                    req.resource_source.as_ref(),
                )
            }
            HostAction::Reload => {
                let yaml = Zeroizing::new(req.yaml.clone().unwrap_or_default());
                let revision = req.revision.unwrap_or(0);
                self.handle_reload(
                    yaml,
                    revision,
                    req.expires_at,
                    diagnostics,
                    req.resource_source.as_ref(),
                )
            }
            HostAction::Disconnect => self.handle_disconnect(),
            HostAction::Probe => self.handle_probe(req.probe.as_ref()),
        };
        resp.request_id = req.request_id.unwrap_or(0);
        resp.session_epoch = req.session_epoch.unwrap_or(0);
        resp
    }
}

struct ParsedTelemetry {
    uploaded: u64,
    downloaded: u64,
    active_tcp: u64,
    flows: Vec<FlowRow>,
    connections: Vec<DiagnosticConnection>,
    partial: bool,
}

fn parse_engine_telemetry(value: serde_json::Value, diagnostics: bool) -> ParsedTelemetry {
    let serde_json::Value::Object(mut obj) = value else {
        return ParsedTelemetry {
            uploaded: 0,
            downloaded: 0,
            active_tcp: 0,
            flows: Vec::new(),
            connections: Vec::new(),
            partial: true,
        };
    };

    let uploaded = obj
        .get("uploaded")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let downloaded = obj
        .get("downloaded")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let active_tcp = obj
        .get("activeTcp")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut partial = obj
        .get("partial")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let mut flows = Vec::new();
    if let Some(serde_json::Value::Array(items)) = obj.remove("flows") {
        let mut used_bytes = 2usize; // "[]"
        for item in items {
            if flows.len() >= MAX_STATUS_FLOW_ROWS {
                partial = true;
                break;
            }
            if let Ok(raw_row) = serde_json::from_value::<FlowRow>(item)
                && let Some(clean) = raw_row.sanitize()
            {
                let row_len = serde_json::to_vec(&clean).map(|v| v.len()).unwrap_or(0);
                let added = row_len + usize::from(!flows.is_empty());
                if used_bytes + added > MAX_STATUS_FLOW_BYTES {
                    partial = true;
                    break;
                }
                used_bytes += added;
                flows.push(clean);
            }
        }
    }

    let mut connections = Vec::new();
    if diagnostics && let Some(serde_json::Value::Array(items)) = obj.remove("connections") {
        for item in items {
            if let Ok(sample) = serde_json::from_value::<DiagnosticConnection>(item)
                && let Some(clean) = sample.sanitize()
            {
                connections.push(clean);
            }
        }
    }

    ParsedTelemetry {
        connections,
        uploaded,
        downloaded,
        active_tcp,
        flows,
        partial,
    }
}

#[cfg(test)]
#[path = "engine_e2e.rs"]
mod engine_e2e;

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::sync::atomic::AtomicU64;

    use super::*;

    struct FakeClock(AtomicU64);

    impl FakeClock {
        fn new(ms: u64) -> Self {
            Self(AtomicU64::new(ms))
        }

        fn advance_secs(&self, secs: u64) {
            self.0.fetch_add(secs * 1000, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct FakeVpnHost {
        establish_calls: Mutex<Vec<bool>>,
        stop_calls: AtomicU64,
        fail_next_establish: AtomicBool,
    }

    impl VpnHostOps for FakeVpnHost {
        fn establish(&self, ipv6: bool) -> Result<OwnedFd, String> {
            self.establish_calls.lock().unwrap().push(ipv6);
            if self.fail_next_establish.swap(false, Ordering::SeqCst) {
                return Err("Failed to establish Android VPN tunnel interface.".to_owned());
            }
            let file = File::open("/dev/null").expect("open /dev/null");
            Ok(OwnedFd::from(file))
        }

        fn protect(&self, _fd: i32) -> bool {
            true
        }

        fn stop(&self) {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct FakeEngine {
        up: u64,
        down: u64,
        reload_count: Arc<AtomicU64>,
        net_changed_count: Arc<AtomicU64>,
        stop_count: Arc<AtomicU64>,
        diagnostics: bool,
        fail_reload: bool,
    }

    impl TunnelEngine for FakeEngine {
        fn traffic(&self) -> Option<dingo_engine::stats::Traffic> {
            Some(dingo_engine::stats::Traffic::new(self.up, self.down))
        }

        fn probe_handle(&self) -> Option<ProbeHandle> {
            None
        }

        fn reload(&mut self, _yaml: &str) -> Result<(), String> {
            self.reload_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_reload {
                Err("reload rejected".to_owned())
            } else {
                Ok(())
            }
        }

        fn set_diagnostics(&mut self, enabled: bool) {
            self.diagnostics = enabled;
        }

        fn status(&mut self) -> Result<serde_json::Value, String> {
            self.up += 100;
            self.down += 200;
            Ok(serde_json::json!({
                "uploaded": self.up,
                "downloaded": self.down,
                "activeTcp": 3,
                "partial": false,
                "connections": [{"id": "00000000-0000-0000-0000-000000000001", "domain": "secret.example",
                    "startedAt": 100, "endedAt": 200, "uploaded": 10, "downloaded": 20},
                    {"domain": "invalid"}],
                "flows": [{"id": "f1", "domain": "example.com", "rule": "MATCH", "policy": "PROXY", "outbound": "hk", "uploaded": 10, "downloaded": 20}]
            }))
        }

        fn network_changed(&mut self) {
            self.net_changed_count.fetch_add(1, Ordering::SeqCst);
        }

        fn data_channel_error(&self) -> Option<String> {
            None
        }

        fn stop(&mut self) -> Result<(), String> {
            self.stop_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeFactory {
        starts: AtomicU64,
        reload_count: Arc<AtomicU64>,
        net_changed_count: Arc<AtomicU64>,
        stop_count: Arc<AtomicU64>,
        fail_next_start: AtomicBool,
    }

    impl TunnelEngineFactory for FakeFactory {
        type Engine = FakeEngine;

        fn inspect_ipv6(&self, yaml: &str) -> Result<bool, String> {
            if yaml.contains("invalid-yaml") {
                return Err("bad yaml".to_owned());
            }
            Ok(yaml.contains("ipv6: true"))
        }

        fn start(
            &self,
            _yaml: &str,
            _tun: OwnedFd,
            _home: &Path,
            _protect: Arc<dyn Fn(i32) -> bool + Send + Sync>,
        ) -> Result<Self::Engine, String> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            if self.fail_next_start.swap(false, Ordering::SeqCst) {
                return Err("engine start failed".to_owned());
            }
            Ok(FakeEngine {
                up: 0,
                down: 0,
                reload_count: Arc::clone(&self.reload_count),
                net_changed_count: Arc::clone(&self.net_changed_count),
                stop_count: Arc::clone(&self.stop_count),
                diagnostics: false,
                fail_reload: false,
            })
        }
    }

    #[test]
    fn resource_source_updates_only_a_running_engine_and_ends_with_the_session() {
        use dingo_core::types::EngineResourceSource::{Dingo, Direct};
        let mgr = AndroidTunnelManager::new(
            FakeFactory::default(),
            Arc::new(FakeVpnHost::default()),
            FakeClock::new(1_700_000_000_000),
            PathBuf::from("/tmp/dingo-test-home"),
        );
        let with = |request: HostRequest, source, token: &str| HostRequest {
            resource_source: Some(HostResourceSource::new(source, "https://dingo.example", token)),
            ..request
        };
        let connect = || HostRequest::connect("ipv6: false\n".into(), 1, false, 1_700_001_000);

        // The engine refuses an unusable token, so nothing starts and it is not repeated.
        let refused = mgr.request(&with(connect(), Dingo, "bad\ntoken"));
        assert_eq!(refused.state, TunnelState::Error);
        assert!(!refused.error.unwrap().contains("bad"));
        let idle = mgr.request(&with(HostRequest::status(false), Dingo, "bad\ntoken"));
        assert_eq!((idle.state, idle.error), (TunnelState::Disconnected, None));

        let connected = mgr.request(&with(connect(), Dingo, "tok-1"));
        assert_eq!(connected.state, TunnelState::Connected);
        let pushed = mgr.request(&with(HostRequest::status(false), Direct, ""));
        assert_eq!((pushed.state, pushed.error), (TunnelState::Connected, None));
        let failed = mgr.request(&with(HostRequest::status(false), Dingo, ""));
        assert_eq!(failed.state, TunnelState::Connected);
        assert!(failed.error.unwrap().contains("login token"));

        mgr.request(&HostRequest::disconnect());
        assert!(!dingo_engine::resource::is_configured());
    }

    #[test]
    fn a_probe_waits_for_a_status_read_instead_of_reporting_busy() {
        let mgr = AndroidTunnelManager::new(
            FakeFactory::default(),
            Arc::new(FakeVpnHost::default()),
            FakeClock::new(1_700_000_000_000),
            PathBuf::from("/tmp/dingo-test-home"),
        );
        mgr.request(&HostRequest::connect("ipv6: false\n".into(), 1, false, 1_700_001_000));
        let probe = || {
            let request = ProbeRequest {
                id: "a".to_owned(),
                revision: 1,
                kind: dingo_core::probe::ProbeKind::Health,
                node: None,
            };
            mgr.request(&HostRequest::probe(request)).error
        };
        thread::scope(|scope| {
            let reading = mgr.engine.lock().unwrap();
            let waiting = scope.spawn(probe);
            thread::sleep(Duration::from_millis(50));
            drop(reading);
            // The fake has no real engine to probe.
            assert_eq!(waiting.join().unwrap().as_deref(), Some("inactive"));
        });
        let _stuck = mgr.engine.lock().unwrap();
        assert_eq!(probe().as_deref(), Some("busy"));
    }

    #[test]
    fn connect_status_ipv6_reestablish_rollback_revoke_and_expiry() {
        let host = Arc::new(FakeVpnHost::default());
        let factory = FakeFactory::default();
        let reload_count = Arc::clone(&factory.reload_count);
        let net_changed_count = Arc::clone(&factory.net_changed_count);
        let stop_count = Arc::clone(&factory.stop_count);
        let clock = FakeClock::new(1_700_000_000_000);
        let mgr = AndroidTunnelManager::new(
            factory,
            Arc::clone(&host),
            clock,
            PathBuf::from("/tmp/dingo-test-home"),
        );

        // 1. Invalid YAML fails BEFORE calling VpnHost.establish().
        let bad = mgr.request(&HostRequest::connect(
            "invalid-yaml".into(),
            1,
            false,
            1_700_001_000,
        ));
        assert_eq!(bad.state, TunnelState::Error);
        assert!(host.establish_calls.lock().unwrap().is_empty());

        // 2. Connect with IPv4 only.
        let mut conn_req = HostRequest::connect("ipv6: false\n".into(), 1, true, 1_700_001_000);
        conn_req.request_id = Some(42);
        conn_req.session_epoch = Some(7);
        let conn = mgr.request(&conn_req);
        assert_eq!(conn.state, TunnelState::Connected);
        assert_eq!(conn.revision, 1);
        assert_eq!(conn.request_id, 42);
        assert_eq!(conn.session_epoch, 7);
        assert_eq!(*host.establish_calls.lock().unwrap(), vec![false]);

        assert!(mgr.engine.lock().unwrap().as_ref().unwrap().diagnostics);
        assert!(mgr.notification_status().connections.is_empty());
        let st = mgr.request(&HostRequest::status(true));
        assert_eq!(st.state, TunnelState::Connected);
        assert_eq!(st.uploaded, 100);
        assert_eq!(st.downloaded, 200);
        assert_eq!(st.connections.len(), 1);
        assert_eq!(st.connections[0].domain, "secret.example");
        assert_eq!(st.flows.len(), 1);

        let sample = mgr.request(&HostRequest::traffic());
        assert_eq!((sample.uploaded, sample.downloaded), (100, 200));
        assert_eq!(sample.connected_at, conn.connected_at);
        assert!(sample.sampled_at.is_some());
        assert!(sample.flows.is_empty() && sample.connections.is_empty());

        // The fake has no real engine to probe.
        let probe = HostRequest::probe(ProbeRequest {
            id: "a".into(),
            revision: 2,
            kind: dingo_core::probe::ProbeKind::Health,
            node: None,
        });
        assert_eq!(mgr.request(&probe).error.as_deref(), Some("inactive"));

        let notif = mgr.notification_status();
        assert_eq!(notif.state, TunnelState::Connected);
        assert!(
            notif.flows.is_empty(),
            "notification status must omit live rows"
        );
        assert!(notif.connections.is_empty());

        // 4. networkChanged forwards to engine.
        mgr.network_changed();
        assert_eq!(net_changed_count.load(Ordering::SeqCst), 1);

        // 5. Same-IPv6 reload uses hot reload without re-establishing TUN.
        let rel1 = mgr.request(&HostRequest::reload(
            "ipv6: false\n# r2".into(),
            2,
            false,
            1_700_002_000,
        ));
        assert_eq!(rel1.state, TunnelState::Connected);
        assert_eq!(rel1.revision, 2);
        assert!(!mgr.engine.lock().unwrap().as_ref().unwrap().diagnostics);
        assert_eq!(reload_count.load(Ordering::SeqCst), 1);
        assert_eq!(*host.establish_calls.lock().unwrap(), vec![false]);

        // 6. IPv6 toggle re-establishes VpnHost with ipv6=true and preserves monotonic counters.
        let rel2 = mgr.request(&HostRequest::reload(
            "ipv6: true\n".into(),
            3,
            true,
            1_700_003_000,
        ));
        assert_eq!(rel2.state, TunnelState::Connected);
        assert_eq!(rel2.revision, 3);
        assert!(mgr.engine.lock().unwrap().as_ref().unwrap().diagnostics);
        assert_eq!(*host.establish_calls.lock().unwrap(), vec![false, true]);
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);
        let restarted = mgr.request(&HostRequest::traffic());
        assert_eq!(restarted.uploaded, notif.uploaded);
        assert_eq!(restarted.downloaded, notif.downloaded);
        // Only a full poll advances this fake engine's counters.
        let st2 = mgr.request(&HostRequest::status(false));
        assert!(st2.connections.is_empty());
        assert!(!mgr.engine.lock().unwrap().as_ref().unwrap().diagnostics);
        assert_eq!(st2.uploaded, restarted.uploaded + 100);
        assert_eq!(st2.downloaded, restarted.downloaded + 200);
        assert!(
            st2.uploaded >= 200,
            "counters must remain monotonic across restart"
        );

        // 7. IPv6 toggle failure rolls back cleanly to last-good config (ipv6=true).
        host.fail_next_establish.store(true, Ordering::SeqCst);
        let rel3 = mgr.request(&HostRequest::reload(
            "ipv6: false\n# fail".into(),
            4,
            true,
            1_700_004_000,
        ));
        assert_eq!(rel3.state, TunnelState::Connected);
        assert_eq!(rel3.revision, 3);
        assert!(mgr.engine.lock().unwrap().as_ref().unwrap().diagnostics);
        assert!(rel3.error.is_some());
        assert_eq!(
            *host.establish_calls.lock().unwrap(),
            vec![false, true, false, true]
        );

        let (notify, events) = std::sync::mpsc::channel();
        mgr.set_external_teardown_hook(Arc::new(move || notify.send(()).unwrap()));

        // 8. OS revoke stops engine, calls VpnHost.stop(), transitions cleanly to Disconnected.
        mgr.handle_os_revoke(|| true);
        events
            .recv_timeout(Duration::from_secs(2))
            .expect("revocation notification");
        let after_revoke = mgr.request(&HostRequest::status(false));
        assert_eq!(after_revoke.state, TunnelState::Disconnected);
        assert_eq!(after_revoke.error_kind, Some(ControlErrorKind::Engine));
        assert_eq!(
            after_revoke.error.as_deref(),
            Some("VPN connection was revoked by the system.")
        );
        let stopped = mgr.request(&HostRequest::disconnect());
        assert_eq!(stopped.state, TunnelState::Disconnected);
        mgr.handle_os_revoke(|| true);
        assert!(mgr.request(&HostRequest::status(false)).error.is_none());
        assert!(host.stop_calls.load(Ordering::SeqCst) >= 1);

        // 9. Expiry triggers automatic teardown.
        let conn2 = mgr.request(&HostRequest::connect(
            "ipv6: false\n".into(),
            5,
            false,
            1_700_000_060,
        ));
        assert_eq!(conn2.state, TunnelState::Connected);
        let stops = host.stop_calls.load(Ordering::SeqCst);
        mgr.handle_os_revoke(|| false);
        assert_eq!(host.stop_calls.load(Ordering::SeqCst), stops);
        let live = mgr.request(&HostRequest::status(false));
        assert_eq!(live.state, TunnelState::Connected);
        assert!(live.error.is_none());
        mgr.clock.advance_secs(120);
        let expired = mgr.request(&HostRequest::status(false));
        assert_eq!(expired.state, TunnelState::Error);
        events
            .recv_timeout(Duration::from_secs(2))
            .expect("expiry notification");
        assert!(expired.error.as_deref().unwrap_or("").contains("expired"));
    }

    #[test]
    fn engine_lifecycle_runs_safely_even_from_inside_tokio_runtime() {
        let host = Arc::new(FakeVpnHost::default());
        let factory = FakeFactory::default();
        let mgr = AndroidTunnelManager::new(
            factory,
            Arc::clone(&host),
            FakeClock::new(1_700_000_000_000),
            PathBuf::from("/tmp/dingo-test-home"),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build tokio runtime");
        let mgr_c = Arc::clone(&mgr);
        rt.block_on(async move {
            let res = tokio::task::spawn_blocking(move || {
                let c = mgr_c.request(&HostRequest::connect(
                    "ipv6: false\n".into(),
                    1,
                    false,
                    1_700_001_000,
                ));
                assert_eq!(c.state, TunnelState::Connected);
                let d = mgr_c.request(&HostRequest::disconnect());
                assert_eq!(d.state, TunnelState::Disconnected);
            })
            .await;
            res.expect("spawn_blocking succeeded");
        });
    }
}
