//! Tunnel lifecycle state machine, expiry enforcement, last-good reload rollback,
//! diagnostics forwarding, and startup/shutdown recovery coordination.
//!
//! Platform-independent core: all production behavior uses `dingo-engine` and `dingo-recovery`
//! via thin trait adapters (`RealEngineFactory` and `RealRecovery`), enabling comprehensive
//! offline unit tests and `--self-test` without touching host networking or TUN devices.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dingo_engine::probe::{ProbeHandle, ProbeRequest};
use zeroize::Zeroizing;

use crate::logging;
use crate::protocol::{
    EngineTelemetry, HostResponse, ResourceSource, TunnelState, ValidatedRequest,
    parse_and_validate_request,
};

/// Maximum sleep slice for the expiry watchdog while a tunnel with an expiry deadline is active.
/// Keeps wall-clock drift bounded even if the system clock jumps without a power-resume event.
const WATCHDOG_MAX_SLEEP_SECS: u64 = 30;
/// How long a probe waits for the engine, inside what `dingo_core::probe` allows over its limits.
const PROBE_ENGINE_WAIT: Duration = Duration::from_millis(500);

/// Stable identity of a verified OS process instance (`pid` + kernel creation timestamp).
/// Combined with retaining the open Win32 process handle, this prevents PID reuse from confusing
/// distinct `Dingo.exe` instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessInstanceId {
    pub pid: u32,
    pub creation_time: u64,
}

/// Callback invoked by an observed mock/test process handle when it exits.
pub type WatchdogWaker = Arc<dyn Fn() + Send + Sync>;

/// Verified owning client process handle whose termination triggers automatic tunnel disconnect
/// and network recovery.
pub trait OwnerProcess: Send + Sync {
    /// Stable process instance identifier (`pid` + creation timestamp).
    fn instance_id(&self) -> ProcessInstanceId;

    /// Non-blocking check returning `true` iff the process has terminated.
    fn has_exited(&self) -> bool;

    /// Optional raw Win32 process `HANDLE` (opened with `PROCESS_SYNCHRONIZE`) for direct,
    /// zero-polling `WaitForMultipleObjects` waiting in the watchdog thread.
    ///
    /// Returns `None` for mock/test process handles.
    #[cfg(windows)]
    fn wait_handle(&self) -> Option<windows_sys::Win32::Foundation::HANDLE> {
        None
    }

    /// Register or clear a waker callback invoked when the process exits.
    ///
    /// Real Win32 handles ignore this because the watchdog waits directly on the kernel `HANDLE`.
    fn set_exit_waker(&self, _waker: Option<WatchdogWaker>) {}
}

/// Verified identity of a local interactive named-pipe client.
#[derive(Clone)]
pub struct CallerIdentity {
    pub pid: u32,
    pub session_id: u32,
    pub user_sid: String,
    /// Verified process handle for the caller. Always `Some` on production Windows named-pipe
    /// connections; may be `None` only in offline tests that do not exercise process monitoring.
    pub process: Option<Arc<dyn OwnerProcess>>,
}

impl fmt::Debug for CallerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerIdentity")
            .field("pid", &self.pid)
            .field("session_id", &self.session_id)
            .field("user_sid", &self.user_sid)
            .field(
                "process_instance",
                &self.process.as_ref().map(|p| p.instance_id()),
            )
            .finish()
    }
}

fn caller_has_exited(caller: &CallerIdentity) -> bool {
    caller.process.as_ref().is_some_and(|p| p.has_exited())
}

/// Clock abstraction for UTC epoch milliseconds (`connectedAt`) and seconds (`expiresAt`).
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;

    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

/// Production wall-clock implementation.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Synchronous tunnel engine instance contract matching `dingo_engine::Engine`.
pub trait EngineHandle: Send {
    fn traffic(&self) -> Option<dingo_engine::stats::Traffic>;
    fn probe_handle(&self) -> Option<ProbeHandle>;
    fn reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String>;
    fn status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String>;
    fn stop(&mut self) -> Result<(), String>;
}

/// Factory for starting a new tunnel engine instance (`dingo_engine::Engine::start`).
pub trait EngineFactory: Send + Sync {
    type Engine: EngineHandle;

    fn start(&self, yaml: &str, diagnostics: bool) -> Result<Self::Engine, String>;

    /// Select where the engine's next resource download comes from; `None` forgets it.
    fn set_resource_source(&self, source: Option<&ResourceSource>) -> Result<(), String> {
        let Some(source) = source else {
            dingo_engine::resource::clear();
            return Ok(());
        };
        dingo_engine::resource::configure(
            &source.source,
            source.server_url.as_deref(),
            source.token.as_deref(),
        )
    }
}

/// Synchronous recovery contract matching `dingo_recovery::{prepare, connected, restore}`.
pub trait RecoveryOps: Send + Sync {
    fn prepare(&self) -> Result<(), String>;
    fn connected(&self) -> Result<(), String>;
    fn restore(&self) -> Result<(), String>;
}

/// Production adapter backed directly by `dingo_engine::Engine`.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct RealEngine(dingo_engine::Engine);

impl EngineHandle for RealEngine {
    fn traffic(&self) -> Option<dingo_engine::stats::Traffic> {
        self.0.traffic()
    }

    fn probe_handle(&self) -> Option<ProbeHandle> {
        self.0.probe_handle()
    }

    fn reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String> {
        self.0.reload(yaml, diagnostics)
    }

    fn status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String> {
        self.0.status(diagnostics)
    }

    fn stop(&mut self) -> Result<(), String> {
        self.0.stop()
    }
}

/// Production engine factory calling `dingo_engine::Engine::start`.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct RealEngineFactory;

impl EngineFactory for RealEngineFactory {
    type Engine = RealEngine;

    fn start(&self, yaml: &str, diagnostics: bool) -> Result<Self::Engine, String> {
        dingo_engine::Engine::start(yaml, diagnostics).map(RealEngine)
    }
}

/// Production recovery adapter calling `dingo_recovery::{prepare, connected, restore}`.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct RealRecovery;

impl RecoveryOps for RealRecovery {
    fn prepare(&self) -> Result<(), String> {
        dingo_recovery::prepare()
    }

    fn connected(&self) -> Result<(), String> {
        dingo_recovery::connected()
    }

    fn restore(&self) -> Result<(), String> {
        dingo_recovery::restore()
    }
}

#[derive(Clone)]
struct SessionOwner {
    user_sid: String,
    session_id: u32,
    process: Option<Arc<dyn OwnerProcess>>,
}

impl SessionOwner {
    fn from_caller(caller: &CallerIdentity) -> Self {
        Self {
            user_sid: caller.user_sid.clone(),
            session_id: caller.session_id,
            process: caller.process.clone(),
        }
    }

    fn has_exited(&self) -> bool {
        self.process.as_ref().is_some_and(|p| p.has_exited())
    }

    fn pid(&self) -> u32 {
        self.process.as_ref().map_or(0, |p| p.instance_id().pid)
    }

    fn matches_caller_process(&self, caller: &CallerIdentity) -> bool {
        match (self.process.as_ref(), caller.process.as_ref()) {
            (Some(a), Some(b)) => a.instance_id() == b.instance_id(),
            (None, None) => true,
            _ => false,
        }
    }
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

    /// Observe fresh engine cumulative counters while guaranteeing session monotonicity
    /// even if an internal reload/rollback restarted the underlying engine.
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

    /// Snapshot current counters into the base before restarting the engine instance.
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
    diagnostics: bool,
    last_good_yaml: Option<Zeroizing<String>>,
    owner: Option<SessionOwner>,
    last_error: Option<String>,
    traffic: TrafficAccumulator,
    /// Monotonic session generation counter to prevent stale expiry events from tearing down
    /// a newly connected or newly renewed session.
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
            diagnostics: false,
            last_good_yaml: None,
            owner: None,
            last_error: None,
            traffic: TrafficAccumulator::default(),
            session_gen: 0,
        }
    }
}

impl LifecycleMeta {
    fn replace_owner(&mut self, next: Option<SessionOwner>) -> Option<Arc<dyn OwnerProcess>> {
        std::mem::replace(&mut self.owner, next).and_then(|o| o.process)
    }

    fn clear_active_session(
        &mut self,
        next_state: TunnelState,
        error: Option<String>,
    ) -> Option<Arc<dyn OwnerProcess>> {
        self.state = next_state;
        self.reloading = false;
        self.pending_revision = 0;
        self.revision = 0;
        self.connected_at_ms = None;
        self.expires_at_secs = None;
        self.diagnostics = false;
        self.last_good_yaml = None;
        // The login token must not outlive the session it was sent for.
        dingo_engine::resource::clear();
        let prev_proc = self.replace_owner(None);
        self.last_error = error;
        self.traffic.reset();
        self.session_gen = self.session_gen.wrapping_add(1);
        prev_proc
    }

    fn check_owner(&self, caller: &CallerIdentity) -> Result<(), &'static str> {
        if let Some(owner) = self.owner.as_ref()
            && (!owner.user_sid.eq_ignore_ascii_case(&caller.user_sid)
                || owner.session_id != caller.session_id)
        {
            return Err("Dingo tunnel is currently active in another Windows user session.");
        }
        Ok(())
    }
}

#[derive(Default)]
struct WatchdogSignal {
    wake_seq: u64,
    pending_logoff_sessions: Vec<u32>,
}

#[cfg(windows)]
struct WinWakeEvent(crate::security::OwnedHandle);

// SAFETY: A Win32 manual-reset event handle is thread-safe for concurrent `SetEvent`,
// `ResetEvent`, `WaitForSingleObject`, and `WaitForMultipleObjects`.
#[cfg(windows)]
unsafe impl Send for WinWakeEvent {}
#[cfg(windows)]
unsafe impl Sync for WinWakeEvent {}

struct WatchdogState {
    mu: Mutex<WatchdogSignal>,
    cv: Condvar,
    #[cfg(windows)]
    wake_event: Option<WinWakeEvent>,
}

impl WatchdogState {
    fn new() -> Self {
        #[cfg(windows)]
        let wake_event = {
            // SAFETY: Anonymous manual-reset unsignaled Win32 event.
            let raw = unsafe {
                windows_sys::Win32::System::Threading::CreateEventW(
                    std::ptr::null(),
                    1,
                    0,
                    std::ptr::null(),
                )
            };
            match crate::security::OwnedHandle::new(raw) {
                Ok(handle) => Some(WinWakeEvent(handle)),
                Err(_) => {
                    let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                    logging::warn(&format!(
                        "Failed to create watchdog wake event (win32={err}); falling back to bounded condvar wait"
                    ));
                    None
                }
            }
        };

        Self {
            mu: Mutex::new(WatchdogSignal::default()),
            cv: Condvar::new(),
            #[cfg(windows)]
            wake_event,
        }
    }

    fn signal_locked(&self) {
        #[cfg(windows)]
        if let Some(ref ev) = self.wake_event {
            // SAFETY: Valid manual-reset event handle owned by `WatchdogState`.
            unsafe {
                let _ = windows_sys::Win32::System::Threading::SetEvent(ev.0.raw());
            }
            return;
        }
        self.cv.notify_all();
    }

    fn wake(&self) {
        if let Ok(mut sig) = self.mu.lock() {
            sig.wake_seq = sig.wake_seq.wrapping_add(1);
            self.signal_locked();
        }
    }

    fn notify_logoff(&self, session_id: u32) {
        if let Ok(mut sig) = self.mu.lock() {
            if !sig.pending_logoff_sessions.contains(&session_id) {
                sig.pending_logoff_sessions.push(session_id);
            }
            sig.wake_seq = sig.wake_seq.wrapping_add(1);
            self.signal_locked();
        }
    }

    fn waker(self: &Arc<Self>) -> WatchdogWaker {
        let state = Arc::clone(self);
        Arc::new(move || state.wake())
    }

    fn wait(
        &self,
        seen_seq: u64,
        shutting_down: &AtomicBool,
        owner_proc: Option<&dyn OwnerProcess>,
        timeout: Option<Duration>,
    ) {
        let Ok(sig) = self.mu.lock() else {
            return;
        };
        if sig.wake_seq != seen_seq
            || !sig.pending_logoff_sessions.is_empty()
            || shutting_down.load(Ordering::Acquire)
        {
            return;
        }

        #[cfg(windows)]
        if let Some(ref ev) = self.wake_event {
            // SAFETY: Reset while holding `self.mu` so no concurrent `wake()` / `notify_logoff()`
            // calling `SetEvent` under `self.mu` can be lost between reset and wait.
            unsafe {
                let _ = windows_sys::Win32::System::Threading::ResetEvent(ev.0.raw());
            }
            drop(sig);

            let timeout_ms = timeout.map_or(
                windows_sys::Win32::System::Threading::INFINITE,
                |d| d.as_millis().min((u32::MAX - 1) as u128).max(1) as u32,
            );
            let wait_result =
                if let Some(proc_handle) = owner_proc.and_then(OwnerProcess::wait_handle) {
                    let handles = [ev.0.raw(), proc_handle];
                    // SAFETY: Both handles stay open for the entire wait (`ev` is owned by `self`
                    // and `proc_handle` is borrowed from the caller's live `Arc<dyn OwnerProcess>`).
                    unsafe {
                        windows_sys::Win32::System::Threading::WaitForMultipleObjects(
                            2,
                            handles.as_ptr(),
                            0,
                            timeout_ms,
                        )
                    }
                } else {
                    // SAFETY: `ev` stays open for the entire wait.
                    unsafe {
                        windows_sys::Win32::System::Threading::WaitForSingleObject(
                            ev.0.raw(),
                            timeout_ms,
                        )
                    }
                };
            if wait_result == windows_sys::Win32::Foundation::WAIT_FAILED {
                let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                logging::warn(&format!("Watchdog wait failed (win32={err})"));
                thread::sleep(Duration::from_millis(100));
            }
            return;
        }

        // Non-Windows path (or Windows fallback if `CreateEventW` failed):
        // If a real Win32 process handle is present in the fallback path, bound sleep to 1s so
        // owner termination is still detected promptly; otherwise sleep until signaled or due.
        #[cfg(windows)]
        let effective_timeout = if owner_proc.and_then(OwnerProcess::wait_handle).is_some() {
            Some(timeout.map_or(Duration::from_secs(1), |d| d.min(Duration::from_secs(1))))
        } else {
            timeout
        };
        #[cfg(not(windows))]
        let effective_timeout = {
            let _ = owner_proc;
            timeout
        };

        match effective_timeout {
            Some(dur) => drop(self.cv.wait_timeout(sig, dur)),
            None => drop(self.cv.wait(sig)),
        }
    }
}

/// Guard returned by [`TunnelManager::start_watchdog`].
///
/// Calling `start_watchdog` more than once on the same manager (or during shutdown) is a no-op
/// returning an empty handle so duplicate watchdog threads are never spawned.
pub struct WatchdogHandle(Option<JoinHandle<()>>);

impl WatchdogHandle {
    pub fn join(self) -> thread::Result<()> {
        match self.0 {
            Some(handle) => handle.join(),
            None => Ok(()),
        }
    }

    pub fn is_active(&self) -> bool {
        self.0.is_some()
    }
}

/// Production type alias for the Windows service manager.
#[cfg_attr(not(windows), allow(dead_code))]
pub type ProductionManager = TunnelManager<RealEngineFactory, RealRecovery, SystemClock>;

/// Owns all shared Dingo Windows host contract state and coordinates `dingo-engine`
/// and `dingo-recovery`.
pub struct TunnelManager<F: EngineFactory, R: RecoveryOps, C: Clock> {
    factory: F,
    recovery: R,
    clock: C,
    /// Serializes mutating lifecycle operations (`connect`, `reload`, `disconnect`, `expire`, `shutdown`).
    op_lock: Mutex<()>,
    /// Protects active `Engine` handle during `status` / `reload` / `stop`.
    engine: Mutex<Option<F::Engine>>,
    /// Lightweight metadata lock held only briefly so `status` never stalls behind `Engine::start`.
    meta: Mutex<LifecycleMeta>,
    /// Signals the expiry/logoff/owner-exit watchdog thread.
    watchdog: Arc<WatchdogState>,
    watchdog_started: AtomicBool,
    shutting_down: AtomicBool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl ProductionManager {
    pub fn new_production() -> Arc<Self> {
        Arc::new(Self::new(RealEngineFactory, RealRecovery, SystemClock))
    }
}

impl<F, R, C> TunnelManager<F, R, C>
where
    F: EngineFactory + 'static,
    R: RecoveryOps + 'static,
    C: Clock + 'static,
{
    pub fn new(factory: F, recovery: R, clock: C) -> Self {
        Self {
            factory,
            recovery,
            clock,
            op_lock: Mutex::new(()),
            engine: Mutex::new(None),
            meta: Mutex::new(LifecycleMeta::default()),
            watchdog: Arc::new(WatchdogState::new()),
            watchdog_started: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
        }
    }

    /// Return the current monotonic session generation if a tunnel is actively `Connected`.
    pub fn active_session_gen(&self) -> Option<u64> {
        self.meta.lock().ok().and_then(|meta| {
            if meta.state == TunnelState::Connected {
                Some(meta.session_gen)
            } else {
                None
            }
        })
    }

    fn clear_session_and_wake(&self, next_state: TunnelState, error: Option<String>) {
        let prev_proc = self
            .meta
            .lock()
            .ok()
            .and_then(|mut meta| meta.clear_active_session(next_state, error));
        if let Some(proc) = prev_proc {
            proc.set_exit_waker(None);
        }
        self.wake_watchdog();
    }

    /// Perform idempotent recovery cleanup at service startup BEFORE accepting pipe connections.
    ///
    /// Never automatically starts any tunnel: service always starts cleanly `Disconnected`.
    pub fn startup_cleanup(&self) -> Result<(), String> {
        let _guard = self
            .op_lock
            .lock()
            .map_err(|_| "Service operation lock poisoned".to_owned())?;
        self.clear_session_and_wake(TunnelState::Disconnected, None);
        self.recovery
            .restore()
            .map_err(|e| logging::sanitize_message(&e))
    }

    /// Spawn the single background watchdog thread that enforces `expiresAt` deadlines,
    /// handles asynchronous `WTS_SESSION_LOGOFF` disconnects, and immediately tears down the
    /// tunnel when the verified owning `Dingo.exe` process exits or crashes.
    ///
    /// Calling this more than once on the same manager (or after shutdown) is a no-op so
    /// duplicate watchdog threads can never leak.
    pub fn start_watchdog(self: &Arc<Self>) -> WatchdogHandle {
        if self.shutting_down.load(Ordering::Acquire)
            || self.watchdog_started.swap(true, Ordering::AcqRel)
        {
            return WatchdogHandle(None);
        }
        let mgr = Arc::clone(self);
        match thread::Builder::new()
            .name("dingo-watchdog".to_owned())
            .spawn(move || mgr.watchdog_loop())
        {
            Ok(handle) => WatchdogHandle(Some(handle)),
            Err(err) => {
                self.watchdog_started.store(false, Ordering::Release);
                panic!("failed to spawn watchdog thread: {err}");
            }
        }
    }

    fn wake_watchdog(&self) {
        self.watchdog.wake();
    }

    /// Non-blocking wakeup invoked from SCM `SERVICE_CONTROL_POWEREVENT` after wake from sleep.
    pub fn notify_power_resume(&self) {
        self.wake_watchdog();
    }

    /// Non-blocking notification invoked from SCM `SERVICE_CONTROL_SESSIONCHANGE` on user logoff.
    pub fn notify_session_logoff(&self, session_id: u32) {
        if session_id == 0 {
            return;
        }
        self.watchdog.notify_logoff(session_id);
    }

    fn watchdog_loop(&self) {
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }

            // 1. Snapshot `wake_seq` and drain pending logoff notifications BEFORE inspecting
            //    `meta`, so any concurrent connect/reload/exit wakeup cannot be missed.
            let (seen_seq, logoff_sessions) = {
                match self.watchdog.mu.lock() {
                    Ok(mut sig) => (
                        sig.wake_seq,
                        std::mem::take(&mut sig.pending_logoff_sessions),
                    ),
                    Err(_) => return,
                }
            };
            for sid in logoff_sessions {
                self.disconnect_if_owner_session(sid);
            }

            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }

            // 2. Inspect active session owner process and expiry deadline.
            let active = self.meta.lock().ok().and_then(|meta| {
                if meta.state == TunnelState::Connected {
                    Some((
                        meta.session_gen,
                        meta.expires_at_secs,
                        meta.owner.as_ref().and_then(|o| o.process.clone()),
                    ))
                } else {
                    None
                }
            });

            let (owner_proc, timeout) = match active {
                Some((session_gen, expires_at, proc)) => {
                    if proc.as_ref().is_some_and(|p| p.has_exited()) {
                        let _ = self.disconnect_if_owner_exited(session_gen);
                        continue;
                    }
                    let timeout = if let Some(exp) = expires_at {
                        let now_secs = self.clock.now_secs();
                        if now_secs >= exp {
                            self.expire_if_due();
                            continue;
                        }
                        let wait_secs = (exp - now_secs).clamp(1, WATCHDOG_MAX_SLEEP_SECS);
                        Some(Duration::from_secs(wait_secs))
                    } else {
                        None
                    };
                    (proc, timeout)
                }
                None => (None, None),
            };

            // 3. Sleep without polling until woken, the owning process exits, or deadline arrives.
            self.watchdog.wait(
                seen_seq,
                &self.shutting_down,
                owner_proc.as_deref(),
                timeout,
            );
        }
    }

    /// Validate and execute one IPC request from an authenticated local interactive client.
    pub fn handle_raw_request(&self, caller: &CallerIdentity, raw_payload: &[u8]) -> HostResponse {
        let req = match parse_and_validate_request(raw_payload) {
            Ok(parsed) => parsed,
            Err(err) => return HostResponse::error(err),
        };
        self.handle_request(caller, req)
    }

    pub fn handle_request(&self, caller: &CallerIdentity, req: ValidatedRequest) -> HostResponse {
        if self.shutting_down.load(Ordering::Acquire) {
            return match req {
                ValidatedRequest::Disconnect => HostResponse::disconnected(),
                _ => HostResponse::error("Dingo service is shutting down."),
            };
        }

        match req {
            ValidatedRequest::Traffic => self.read_traffic(caller).unwrap_or_default(),
            ValidatedRequest::Probe(probe) => self.handle_probe(caller, probe),
            ValidatedRequest::Status {
                diagnostics,
                revision,
                expires_at,
                resource_source,
            } => {
                if let Some(source) = resource_source
                    && let Some(failure) = self.update_resource_source(caller, &source)
                {
                    return failure;
                }
                self.handle_status(caller, diagnostics, revision, expires_at)
            }
            ValidatedRequest::Connect {
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source,
            } => self.handle_connect(
                caller,
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source.as_ref(),
            ),
            ValidatedRequest::Reload {
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source,
            } => self.handle_reload(
                caller,
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source.as_ref(),
            ),
            ValidatedRequest::Disconnect => self.handle_disconnect(caller),
        }
    }

    /// Apply a changed setting or login token to the running engine. Without one there is nothing
    /// to update: the next connect carries it. Returns a reply only on failure. Another session's
    /// caller changes nothing and is left to `handle_status`, which refuses it like any status.
    fn update_resource_source(
        &self,
        caller: &CallerIdentity,
        source: &ResourceSource,
    ) -> Option<HostResponse> {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return Some(HostResponse::error("Dingo service operation lock failed."));
        };
        {
            let Ok(meta) = self.meta.lock() else {
                return Some(HostResponse::error("Dingo service state lock failed."));
            };
            if meta.check_owner(caller).is_err() || meta.state != TunnelState::Connected {
                return None;
            }
        }
        // Snapshot while `op_lock` is held, so the session is still the one checked above.
        self.factory
            .set_resource_source(Some(source))
            .err()
            .map(|err| self.connected_snapshot_with_error(err))
    }

    // Sample without draining flows or advancing the status/reload accounting baseline.
    fn read_traffic(&self, caller: &CallerIdentity) -> Option<HostResponse> {
        let meta = self.meta.try_lock().ok()?;
        meta.check_owner(caller).ok()?;
        if meta.owner.as_ref().is_some_and(SessionOwner::has_exited) {
            return None;
        }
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

    /// Runs for up to `MAX_PROBE_TIME` on the caller's pipe thread, holding no lock meanwhile:
    /// connect, reload and disconnect go ahead, and stopping the engine ends the probe.
    fn handle_probe(&self, caller: &CallerIdentity, request: ProbeRequest) -> HostResponse {
        let outcome = self
            .probe_target(caller)
            .and_then(|(handle, revision)| handle.run(request, revision));
        match outcome {
            Ok(result) => HostResponse {
                state: TunnelState::Connected,
                probe_result: Some(result),
                partial: true,
                ..HostResponse::default()
            },
            Err(error) => HostResponse::error(error),
        }
    }

    /// The running engine and its revision. A status read holds the engine for a moment, which is
    /// not the `busy` of a running probe, so wait for it without holding any lock.
    fn probe_target(&self, caller: &CallerIdentity) -> Result<(ProbeHandle, u64), &'static str> {
        let deadline = Instant::now() + PROBE_ENGINE_WAIT;
        loop {
            if let Some(target) = self.try_probe_target(caller)? {
                return Ok(target);
            }
            if Instant::now() >= deadline {
                return Err("busy");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// `None` while something else holds the engine.
    fn try_probe_target(
        &self,
        caller: &CallerIdentity,
    ) -> Result<Option<(ProbeHandle, u64)>, &'static str> {
        let meta = self.meta.lock().map_err(|_| "failed")?;
        meta.check_owner(caller).map_err(|_| "failed")?;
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
        let handle = engine.as_ref().and_then(EngineHandle::probe_handle);
        Ok(Some((handle.ok_or("inactive")?, meta.revision)))
    }

    fn handle_status(
        &self,
        caller: &CallerIdentity,
        diagnostics: bool,
        req_revision: Option<u64>,
        req_expires_at: Option<u64>,
    ) -> HostResponse {
        let now_secs = self.clock.now_secs();
        let mut wake_needed = false;

        let (
            state,
            reloading,
            connected_at,
            revision,
            cached_up,
            cached_down,
            should_expire,
            exited_owner_gen,
        ) = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if let Err(denied) = meta.check_owner(caller) {
                return HostResponse::error(denied);
            }

            match meta.state {
                TunnelState::Disconnected => return HostResponse::disconnected(),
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
                        ..HostResponse::disconnected()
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
                        ..HostResponse::disconnected()
                    };
                }
                TunnelState::Connected => {
                    let owner_exited_gen = if meta.owner.as_ref().is_some_and(SessionOwner::has_exited)
                    {
                        Some(meta.session_gen)
                    } else {
                        None
                    };

                    // Apply status renewal when revision matches the live session and owner is alive.
                    // Never replace `meta.owner` on `status` so a second short-lived client polling
                    // status cannot steal or prematurely drop the active owner's tunnel.
                    if owner_exited_gen.is_none()
                        && let (Some(r), Some(new_exp)) = (req_revision, req_expires_at)
                        && r == meta.revision
                        && new_exp > now_secs
                    {
                        let should_update = meta
                            .expires_at_secs
                            .is_none_or(|existing| new_exp > existing);
                        if should_update {
                            meta.expires_at_secs = Some(new_exp);
                            wake_needed = true;
                            logging::info(&format!(
                                "Renewed tunnel expiry (revision={r}, expiresAt={new_exp})"
                            ));
                        }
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
                        owner_exited_gen,
                    )
                }
            }
        };

        if let Some(exited_gen) = exited_owner_gen {
            if self.disconnect_if_owner_exited(exited_gen) {
                return HostResponse::disconnected();
            }
            let Ok(meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if let Err(denied) = meta.check_owner(caller) {
                return HostResponse::error(denied);
            }
            return match meta.state {
                TunnelState::Connected => {
                    let (up, down) = meta.traffic.totals();
                    HostResponse {
                        state: TunnelState::Connected,
                        uploaded: up,
                        downloaded: down,
                        connected_at: meta.connected_at_ms,
                        error: None,
                        revision: meta.revision,
                        connections: Vec::new(),
                        active_tcp: 0,
                        flows: Vec::new(),
                        sampled_at: None,
                        partial: true,
                        probe_result: None,
                    }
                }
                TunnelState::Error => HostResponse::error(
                    meta.last_error
                        .clone()
                        .unwrap_or_else(|| "Tunnel engine error".to_owned()),
                ),
                _ => HostResponse::disconnected(),
            };
        }

        if wake_needed {
            self.wake_watchdog();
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
            return HostResponse::disconnected();
        }

        // If a reload is currently in flight, avoid stalling status polls.
        if reloading {
            return HostResponse {
                state: TunnelState::Connected,
                uploaded: cached_up,
                downloaded: cached_down,
                connected_at,
                error: None,
                revision,
                connections: Vec::new(),
                active_tcp: 0,
                flows: Vec::new(),
                sampled_at: None,
                partial: true,
                probe_result: None,
            };
        }

        let engine_result = {
            let Ok(mut slot) = self.engine.try_lock() else {
                // Reload/disconnect holds engine slot right now; return cached snapshot without blocking.
                return HostResponse {
                    state: TunnelState::Connected,
                    uploaded: cached_up,
                    downloaded: cached_down,
                    connected_at,
                    error: None,
                    revision,
                    connections: Vec::new(),
                    active_tcp: 0,
                    flows: Vec::new(),
                    sampled_at: None,
                    partial: true,
                    probe_result: None,
                };
            };
            slot.as_mut().map(|engine| engine.status(diagnostics))
        };

        match engine_result {
            None => {
                // Tunnel transitioned out of Connected concurrently; return fresh meta snapshot.
                let Ok(meta) = self.meta.lock() else {
                    return HostResponse::error("Dingo service state lock failed.");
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
                            ..HostResponse::disconnected()
                        }
                    }
                    _ => HostResponse::disconnected(),
                }
            }
            Some(Ok(val)) => {
                let telemetry = EngineTelemetry::from_engine_value(val, diagnostics);
                let (up, down, live_conn_at, live_rev) = match self.meta.lock() {
                    Ok(mut meta) => {
                        if meta.state != TunnelState::Connected {
                            return HostResponse::disconnected();
                        }
                        meta.diagnostics = diagnostics;
                        let (u, d) = meta
                            .traffic
                            .observe(telemetry.uploaded, telemetry.downloaded);
                        (u, d, meta.connected_at_ms, meta.revision)
                    }
                    Err(_) => (
                        telemetry.uploaded,
                        telemetry.downloaded,
                        connected_at,
                        revision,
                    ),
                };

                HostResponse {
                    state: TunnelState::Connected,
                    uploaded: up,
                    downloaded: down,
                    connected_at: live_conn_at,
                    error: None,
                    revision: live_rev,
                    connections: telemetry.connections,
                    active_tcp: telemetry.active_tcp,
                    flows: telemetry.flows,
                    sampled_at: None,
                    partial: telemetry.partial,
                    probe_result: None,
                }
            }
            Some(Err(err)) => {
                let clean = logging::sanitize_message(&err);
                logging::warn(&format!("Engine status query failed while connected: {clean}"));
                HostResponse {
                    state: TunnelState::Connected,
                    uploaded: cached_up,
                    downloaded: cached_down,
                    connected_at,
                    error: None,
                    revision,
                    connections: Vec::new(),
                    active_tcp: 0,
                    flows: Vec::new(),
                    sampled_at: None,
                    partial: true,
                    probe_result: None,
                }
            }
        }
    }

    fn handle_connect(
        &self,
        caller: &CallerIdentity,
        yaml: Zeroizing<String>,
        revision: u64,
        diagnostics: bool,
        expires_at: Option<u64>,
        resource_source: Option<&ResourceSource>,
    ) -> HostResponse {
        let now_secs = self.clock.now_secs();
        if let Some(exp) = expires_at
            && exp <= now_secs
        {
            return HostResponse::error("VPN configuration has expired.");
        }

        if caller_has_exited(caller) {
            logging::info("Ignoring connect request from already-exited Dingo.exe process");
            return HostResponse::disconnected();
        }

        let Ok(_op_guard) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        // Re-check expiry under op_lock in case connect waited behind another operation.
        if let Some(exp) = expires_at
            && exp <= self.clock.now_secs()
        {
            return HostResponse::error("VPN configuration has expired.");
        }

        if self.shutting_down.load(Ordering::Acquire) {
            return HostResponse::error("Dingo service is shutting down.");
        }

        if caller_has_exited(caller) {
            logging::info("Ignoring connect request: client Dingo.exe exited before start");
            return HostResponse::disconnected();
        }

        // If a previous session's owning process already exited before the watchdog ran,
        // tear it down cleanly before checking ownership or deciding whether to reload.
        let _ = self.teardown_if_owner_exited_locked("before connect");

        // Check ownership and whether we are already connected (if connected, delegate to reload).
        let (already_connected, prev_owner_proc) = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if let Err(denied) = meta.check_owner(caller) {
                return HostResponse::error(denied);
            }
            if meta.state == TunnelState::Connected {
                (true, None)
            } else {
                meta.state = TunnelState::Connecting;
                meta.reloading = false;
                meta.pending_revision = revision;
                meta.last_error = None;
                let prev = meta.replace_owner(Some(SessionOwner::from_caller(caller)));
                (false, prev)
            }
        };
        if let Some(prev) = prev_owner_proc {
            prev.set_exit_waker(None);
        }

        if already_connected {
            return self.reload_locked(
                caller,
                yaml,
                revision,
                diagnostics,
                expires_at,
                resource_source,
            );
        }

        logging::info(&format!(
            "Connect requested (revision={revision}, yamlBytes={}, diag={diagnostics}, expiresAt={})",
            yaml.len(),
            expires_at.unwrap_or(0)
        ));

        if let Err(err) = self.factory.set_resource_source(resource_source) {
            self.fail_connect_state(err.clone());
            return HostResponse::error(err);
        }

        // Step 1: Prepare durable recovery journal before starting the engine.
        if let Err(err) = self.recovery.prepare() {
            let msg = format!(
                "Failed to prepare network recovery state: {}",
                logging::sanitize_message(&err)
            );
            logging::error(&msg);
            self.fail_connect_state(msg.clone());
            return HostResponse::error(msg);
        }

        if self.shutting_down.load(Ordering::Acquire) {
            let _ = self.recovery.restore();
            self.fail_connect_state("Dingo service is shutting down.".to_owned());
            return HostResponse::error("Dingo service is shutting down.");
        }
        if caller_has_exited(caller) {
            let _ = self.recovery.restore();
            logging::info("Owning Dingo.exe exited after prepare; aborting connect and restoring");
            self.clear_session_and_wake(TunnelState::Disconnected, None);
            return HostResponse::disconnected();
        }

        // Step 2: Start synchronous engine.
        let mut engine = match self.factory.start(&yaml, diagnostics) {
            Ok(eng) => eng,
            Err(err) => {
                let msg = logging::sanitize_message(&err);
                let msg = if msg.is_empty() {
                    "Engine start failed".to_owned()
                } else {
                    msg
                };
                logging::error(&format!("Engine start failed: {msg}"));
                if let Err(rec_err) = self.recovery.restore() {
                    logging::warn(&format!(
                        "Recovery restore after start failure reported error: {}",
                        logging::sanitize_message(&rec_err)
                    ));
                }
                self.fail_connect_state(msg.clone());
                return HostResponse::error(msg);
            }
        };

        if self.shutting_down.load(Ordering::Acquire) {
            let _ = engine.stop();
            let _ = self.recovery.restore();
            self.fail_connect_state("Dingo service is shutting down.".to_owned());
            return HostResponse::error("Dingo service is shutting down.");
        }
        if caller_has_exited(caller) {
            let _ = engine.stop();
            let _ = self.recovery.restore();
            logging::info("Owning Dingo.exe exited during engine start; stopping and restoring");
            self.clear_session_and_wake(TunnelState::Disconnected, None);
            return HostResponse::disconnected();
        }

        // Step 3: Check/apply DNS & journal Dingo routes after engine start.
        if let Err(err) = self.recovery.connected() {
            let msg = format!(
                "Failed to configure tunnel DNS recovery state: {}",
                logging::sanitize_message(&err)
            );
            logging::error(&msg);
            if let Err(stop_err) = engine.stop() {
                logging::warn(&format!(
                    "Engine stop after recovery.connected() failure reported error: {}",
                    logging::sanitize_message(&stop_err)
                ));
            }
            if let Err(rec_err) = self.recovery.restore() {
                logging::warn(&format!(
                    "Recovery restore after recovery.connected() failure reported error: {}",
                    logging::sanitize_message(&rec_err)
                ));
            }
            self.fail_connect_state(msg.clone());
            return HostResponse::error(msg);
        }

        if self.shutting_down.load(Ordering::Acquire) {
            let _ = engine.stop();
            let _ = self.recovery.restore();
            self.fail_connect_state("Dingo service is shutting down.".to_owned());
            return HostResponse::error("Dingo service is shutting down.");
        }
        if caller_has_exited(caller) {
            let _ = engine.stop();
            let _ = self.recovery.restore();
            logging::info("Owning Dingo.exe exited before connect commit; stopping and restoring");
            self.clear_session_and_wake(TunnelState::Disconnected, None);
            return HostResponse::disconnected();
        }

        // Re-check expiry in case connect took past the deadline.
        if let Some(exp) = expires_at
            && self.clock.now_secs() >= exp
        {
            let _ = engine.stop();
            let _ = self.recovery.restore();
            let msg = "VPN configuration has expired.".to_owned();
            self.fail_connect_state(msg.clone());
            return HostResponse::error(msg);
        }

        // Step 4: Commit active session.
        let connected_at_ms = self.clock.now_ms().max(1);
        {
            let Ok(mut slot) = self.engine.lock() else {
                let _ = engine.stop();
                let _ = self.recovery.restore();
                return HostResponse::error("Dingo service engine lock failed.");
            };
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
            meta.diagnostics = diagnostics;
            meta.last_good_yaml = Some(yaml);
            meta.last_error = None;
            meta.traffic.reset();
            meta.session_gen = meta.session_gen.wrapping_add(1);
        }

        if let Some(proc) = caller.process.as_ref() {
            proc.set_exit_waker(Some(self.watchdog.waker()));
        }
        self.wake_watchdog();
        logging::info(&format!(
            "Tunnel connected (revision={revision}, expiresAt={})",
            expires_at.unwrap_or(0)
        ));

        HostResponse {
            state: TunnelState::Connected,
            uploaded: 0,
            downloaded: 0,
            connected_at: Some(connected_at_ms),
            error: None,
            revision,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            sampled_at: None,
            partial: false,
            probe_result: None,
        }
    }

    fn fail_connect_state(&self, msg: String) {
        self.clear_session_and_wake(TunnelState::Error, Some(msg));
    }

    fn handle_reload(
        &self,
        caller: &CallerIdentity,
        yaml: Zeroizing<String>,
        revision: u64,
        diagnostics: bool,
        expires_at: Option<u64>,
        resource_source: Option<&ResourceSource>,
    ) -> HostResponse {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        if self.shutting_down.load(Ordering::Acquire) {
            return HostResponse::error("Dingo service is shutting down.");
        }

        if self.teardown_if_owner_exited_locked("before reload") {
            return HostResponse {
                state: TunnelState::Disconnected,
                error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                ..HostResponse::disconnected()
            };
        }

        {
            let Ok(meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if let Err(denied) = meta.check_owner(caller) {
                return HostResponse::error(denied);
            }
            if meta.state != TunnelState::Connected {
                return HostResponse {
                    state: meta.state,
                    error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                    ..HostResponse::disconnected()
                };
            }
        }

        if caller_has_exited(caller) {
            return self.connected_snapshot_with_error(
                "Client process exited before reload.".to_owned(),
            );
        }

        self.reload_locked(
            caller,
            yaml,
            revision,
            diagnostics,
            expires_at,
            resource_source,
        )
    }

    /// Execute a reload while holding `op_lock`. Preserves last-good configuration on failure
    /// and rolls back automatically if the underlying engine died during reload.
    fn reload_locked(
        &self,
        caller: &CallerIdentity,
        yaml: Zeroizing<String>,
        revision: u64,
        diagnostics: bool,
        expires_at: Option<u64>,
        resource_source: Option<&ResourceSource>,
    ) -> HostResponse {
        let now_secs = self.clock.now_secs();
        if let Some(exp) = expires_at
            && exp <= now_secs
        {
            // Check whether the currently active session has also expired.
            if self.is_current_session_expired_locked() {
                self.teardown_locked(
                    TunnelState::Error,
                    Some("VPN configuration expired. Please reconnect to renew.".to_owned()),
                );
                return HostResponse::error(
                    "VPN configuration expired. Please reconnect to renew.",
                );
            }
            return self.connected_snapshot_with_error("VPN configuration has expired.".to_owned());
        }

        if let Err(err) = self.factory.set_resource_source(resource_source) {
            return self.connected_snapshot_with_error(err);
        }

        // Snapshot last-good state and mark `reloading = true`.
        let (prev_yaml, prev_rev, prev_diag, prev_expires, connected_at_ms) = {
            let Ok(mut meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if meta.state != TunnelState::Connected {
                return HostResponse {
                    state: meta.state,
                    error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                    ..HostResponse::disconnected()
                };
            }
            meta.reloading = true;
            (
                meta.last_good_yaml.clone(),
                meta.revision,
                meta.diagnostics,
                meta.expires_at_secs,
                meta.connected_at_ms,
            )
        };

        logging::info(&format!(
            "Reload requested (revision={revision}, prevRevision={prev_rev}, yamlBytes={}, diag={diagnostics}, expiresAt={})",
            yaml.len(),
            expires_at.unwrap_or(0)
        ));

        let Ok(mut engine_slot) = self.engine.lock() else {
            self.clear_reloading_flag();
            return HostResponse::error("Dingo service engine lock failed.");
        };

        let Some(engine) = engine_slot.as_mut() else {
            drop(engine_slot);
            self.teardown_locked(
                TunnelState::Disconnected,
                None,
            );
            return HostResponse {
                state: TunnelState::Disconnected,
                error: Some("Cannot reload: VPN tunnel is not connected.".to_owned()),
                ..HostResponse::disconnected()
            };
        };

        match engine.reload(&yaml, diagnostics) {
            Ok(()) => {
                if self.shutting_down.load(Ordering::Acquire) {
                    drop(engine_slot);
                    self.teardown_locked(TunnelState::Disconnected, None);
                    return HostResponse::error("Dingo service is shutting down.");
                }

                // Re-verify / update Dingo-owned DNS & routes (safe and idempotent).
                if let Err(rec_err) = self.recovery.connected() {
                    let clean_rec = logging::sanitize_message(&rec_err);
                    logging::error(&format!(
                        "recovery.connected() failed after reload (revision={revision}): {clean_rec}"
                    ));
                    return self.rollback_after_reload_failure(
                        engine_slot,
                        prev_yaml,
                        prev_rev,
                        prev_diag,
                        prev_expires,
                        connected_at_ms,
                        format!("Failed to refresh tunnel DNS after reload: {clean_rec}"),
                        false,
                    );
                }

                drop(engine_slot);

                let caller_dead = caller_has_exited(caller);
                let (up, down, swapped_procs, owner_dead) = {
                    let Ok(mut meta) = self.meta.lock() else {
                        return HostResponse::error("Dingo service state lock failed.");
                    };
                    meta.reloading = false;
                    meta.revision = revision;
                    meta.diagnostics = diagnostics;
                    meta.last_good_yaml = Some(yaml);
                    if let Some(exp) = expires_at {
                        meta.expires_at_secs = Some(exp);
                    }
                    meta.last_error = None;
                    let swapped = if !caller_dead
                        && meta
                            .owner
                            .as_ref()
                            .is_some_and(|o| !o.matches_caller_process(caller))
                    {
                        let old = meta.replace_owner(Some(SessionOwner::from_caller(caller)));
                        meta.session_gen = meta.session_gen.wrapping_add(1);
                        Some((old, caller.process.clone()))
                    } else {
                        None
                    };
                    let dead = meta.owner.as_ref().is_some_and(SessionOwner::has_exited);
                    let (u, d) = meta.traffic.totals();
                    (u, d, swapped, dead)
                };
                if let Some((old_proc, new_proc)) = swapped_procs {
                    if let Some(old) = old_proc {
                        old.set_exit_waker(None);
                    }
                    if let Some(new) = new_proc {
                        new.set_exit_waker(Some(self.watchdog.waker()));
                    }
                }
                if owner_dead {
                    logging::info(
                        "Owning Dingo.exe process exited during reload; disconnecting tunnel",
                    );
                    self.teardown_locked(TunnelState::Disconnected, None);
                    return HostResponse::disconnected();
                }

                self.wake_watchdog();
                logging::info(&format!("Reload succeeded (revision={revision})"));

                HostResponse {
                    state: TunnelState::Connected,
                    uploaded: up,
                    downloaded: down,
                    connected_at: connected_at_ms,
                    error: None,
                    revision,
                    connections: Vec::new(),
                    active_tcp: 0,
                    flows: Vec::new(),
                    sampled_at: None,
                    partial: false,
                    probe_result: None,
                }
            }
            Err(reload_err) => {
                let clean_err = logging::sanitize_message(&reload_err);
                let clean_err = if clean_err.is_empty() {
                    "Reload failed".to_owned()
                } else {
                    clean_err
                };
                logging::error(&format!(
                    "Reload failed (revision={revision}, prevRevision={prev_rev}): {clean_err}"
                ));

                if self.shutting_down.load(Ordering::Acquire) {
                    drop(engine_slot);
                    self.teardown_locked(TunnelState::Disconnected, None);
                    return HostResponse::error("Dingo service is shutting down.");
                }

                // Probe whether the existing engine remained healthy on the last-good config.
                if let Ok(status_val) = engine.status(prev_diag) {
                    let telemetry = EngineTelemetry::from_engine_value(status_val, false);
                    drop(engine_slot);
                    let (up, down) = match self.meta.lock() {
                        Ok(mut meta) => {
                            meta.reloading = false;
                            meta.traffic
                                .observe(telemetry.uploaded, telemetry.downloaded)
                        }
                        Err(_) => (0, 0),
                    };
                    if self.teardown_if_owner_exited_locked("during rejected reload") {
                        return HostResponse::disconnected();
                    }
                    logging::info(&format!(
                        "Reload rejected while preserving active last-good configuration (revision={prev_rev})"
                    ));
                    return HostResponse {
                        state: TunnelState::Connected,
                        uploaded: up,
                        downloaded: down,
                        connected_at: connected_at_ms,
                        error: Some(clean_err),
                        revision: prev_rev,
                        connections: Vec::new(),
                        active_tcp: 0,
                        flows: Vec::new(),
                        sampled_at: None,
                        partial: false,
                        probe_result: None,
                    };
                }

                // Engine is no longer healthy after failed reload; roll back to last-good YAML.
                self.rollback_after_reload_failure(
                    engine_slot,
                    prev_yaml,
                    prev_rev,
                    prev_diag,
                    prev_expires,
                    connected_at_ms,
                    clean_err,
                    true,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_after_reload_failure(
        &self,
        mut engine_slot: std::sync::MutexGuard<'_, Option<F::Engine>>,
        prev_yaml: Option<Zeroizing<String>>,
        prev_rev: u64,
        prev_diag: bool,
        prev_expires: Option<u64>,
        connected_at_ms: Option<u64>,
        cause: String,
        engine_already_unhealthy: bool,
    ) -> HostResponse {
        logging::warn(&format!(
            "Attempting rollback to last-good configuration (revision={prev_rev})"
        ));

        // First try in-place reload back to last-good if the engine is still running.
        if !engine_already_unhealthy
            && let (Some(prev), Some(eng)) = (prev_yaml.as_ref(), engine_slot.as_mut())
            && eng.reload(prev, prev_diag).is_ok()
            && self.recovery.connected().is_ok()
        {
            drop(engine_slot);
            let (up, down) = match self.meta.lock() {
                Ok(mut meta) => {
                    meta.reloading = false;
                    meta.revision = prev_rev;
                    meta.diagnostics = prev_diag;
                    meta.expires_at_secs = prev_expires;
                    meta.traffic.totals()
                }
                Err(_) => (0, 0),
            };
            if self.teardown_if_owner_exited_locked("during in-place rollback") {
                return HostResponse::disconnected();
            }
            self.wake_watchdog();
            logging::info(&format!(
                "In-place rollback to revision={prev_rev} succeeded"
            ));
            return HostResponse {
                state: TunnelState::Connected,
                uploaded: up,
                downloaded: down,
                connected_at: connected_at_ms,
                error: Some(cause),
                revision: prev_rev,
                connections: Vec::new(),
                active_tcp: 0,
                flows: Vec::new(),
                sampled_at: None,
                partial: false,
                probe_result: None,
            };
        }

        // Stop the broken engine before starting fresh from last-good YAML.
        if let Some(mut old_engine) = engine_slot.take()
            && let Err(stop_err) = old_engine.stop()
        {
            logging::warn(&format!(
                "Engine stop prior to rollback reported error: {}",
                logging::sanitize_message(&stop_err)
            ));
        }

        if let Ok(mut meta) = self.meta.lock() {
            meta.traffic.rollover_for_restart();
        }

        if !self.shutting_down.load(Ordering::Acquire)
            && let Some(prev) = prev_yaml
            && prev_expires.is_none_or(|exp| self.clock.now_secs() < exp)
        {
            match self.factory.start(&prev, prev_diag) {
                Ok(mut rb_engine) => match self.recovery.connected() {
                    Ok(()) => {
                        *engine_slot = Some(rb_engine);
                        drop(engine_slot);
                        let (up, down) = match self.meta.lock() {
                            Ok(mut meta) => {
                                meta.reloading = false;
                                meta.revision = prev_rev;
                                meta.diagnostics = prev_diag;
                                meta.expires_at_secs = prev_expires;
                                meta.last_good_yaml = Some(prev);
                                meta.traffic.totals()
                            }
                            Err(_) => (0, 0),
                        };
                        if self.teardown_if_owner_exited_locked("during restart rollback") {
                            return HostResponse::disconnected();
                        }
                        self.wake_watchdog();
                        logging::info(&format!(
                            "Restart rollback to last-good revision={prev_rev} succeeded"
                        ));
                        return HostResponse {
                            state: TunnelState::Connected,
                            uploaded: up,
                            downloaded: down,
                            connected_at: connected_at_ms,
                            error: Some(format!(
                                "Reload restart failed; previous configuration restored ({cause})"
                            )),
                            revision: prev_rev,
                            connections: Vec::new(),
                            active_tcp: 0,
                            flows: Vec::new(),
                            sampled_at: None,
                            partial: false,
                            probe_result: None,
                        };
                    }
                    Err(rec_err) => {
                        logging::error(&format!(
                            "Rollback recovery.connected() failed: {}",
                            logging::sanitize_message(&rec_err)
                        ));
                        let _ = rb_engine.stop();
                    }
                },
                Err(rb_err) => {
                    logging::error(&format!(
                        "Rollback engine start failed: {}",
                        logging::sanitize_message(&rb_err)
                    ));
                }
            }
        }

        // Rollback also failed: perform full cleanup and surface Error state.
        drop(engine_slot);
        if let Err(rec_err) = self.recovery.restore() {
            logging::error(&format!(
                "Recovery restore after failed rollback reported error: {}",
                logging::sanitize_message(&rec_err)
            ));
        }

        let err_msg = if cause.is_empty() {
            "Reload restart and rollback failed".to_owned()
        } else {
            format!("Reload restart and rollback failed: {cause}")
        };
        self.clear_session_and_wake(TunnelState::Error, Some(err_msg.clone()));
        HostResponse::error(err_msg)
    }

    fn clear_reloading_flag(&self) {
        if let Ok(mut meta) = self.meta.lock() {
            meta.reloading = false;
        }
    }

    fn connected_snapshot_with_error(&self, error: String) -> HostResponse {
        let Ok(meta) = self.meta.lock() else {
            return HostResponse::error(error);
        };
        let (up, down) = meta.traffic.totals();
        HostResponse {
            state: meta.state,
            uploaded: up,
            downloaded: down,
            connected_at: meta.connected_at_ms,
            error: Some(error),
            revision: meta.revision,
            connections: Vec::new(),
            active_tcp: 0,
            flows: Vec::new(),
            sampled_at: None,
            partial: false,
            probe_result: None,
        }
    }

    fn handle_disconnect(&self, caller: &CallerIdentity) -> HostResponse {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return HostResponse::error("Dingo service operation lock failed.");
        };

        {
            let Ok(meta) = self.meta.lock() else {
                return HostResponse::error("Dingo service state lock failed.");
            };
            if let Err(denied) = meta.check_owner(caller) {
                return HostResponse::error(denied);
            }
        }

        logging::info("Disconnect requested");
        self.teardown_locked(TunnelState::Disconnected, None);
        HostResponse::disconnected()
    }

    /// While holding `op_lock`, tear down the active session if its owning process has exited.
    fn teardown_if_owner_exited_locked(&self, context: &str) -> bool {
        let exited_info = self.meta.lock().ok().and_then(|meta| {
            if meta.state == TunnelState::Connected
                && let Some(owner) = meta.owner.as_ref()
                && owner.has_exited()
            {
                return Some((owner.pid(), owner.session_id, meta.revision, meta.session_gen));
            }
            None
        });
        let Some((pid, session_id, rev, session_gen)) = exited_info else {
            return false;
        };
        logging::info(&format!(
            "Owning Dingo.exe process exited {context} (pid={pid}, session={session_id}, revision={rev}, gen={session_gen}); disconnecting tunnel"
        ));
        self.teardown_locked(TunnelState::Disconnected, None);
        true
    }

    /// Disconnect and restore network state iff the active tunnel session still has generation
    /// `expected_gen` and its owning client process has exited.
    ///
    /// Guarding on both `session_gen` and a live `has_exited()` re-check under `op_lock` ensures a
    /// stale watchdog wakeup from an earlier session can never tear down a newer session (even if
    /// the OS later recycled the PID).
    pub fn disconnect_if_owner_exited(&self, expected_gen: u64) -> bool {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return false;
        };
        let exited_info = self.meta.lock().ok().and_then(|meta| {
            if meta.state == TunnelState::Connected
                && meta.session_gen == expected_gen
                && let Some(owner) = meta.owner.as_ref()
                && owner.has_exited()
            {
                return Some((owner.pid(), owner.session_id, meta.revision));
            }
            None
        });
        let Some((pid, session_id, rev)) = exited_info else {
            return false;
        };

        logging::info(&format!(
            "Owning Dingo.exe process exited (pid={pid}, session={session_id}, revision={rev}, gen={expected_gen}); disconnecting tunnel"
        ));
        self.teardown_locked(TunnelState::Disconnected, None);
        true
    }

    fn disconnect_if_owner_session(&self, session_id: u32) {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return;
        };
        let matches_owner = self.meta.lock().ok().is_some_and(|meta| {
            meta.state == TunnelState::Connected
                && meta
                    .owner
                    .as_ref()
                    .is_some_and(|owner| owner.session_id == session_id)
        });
        if matches_owner {
            logging::info(&format!(
                "Owning interactive session {session_id} logged off; disconnecting tunnel"
            ));
            self.teardown_locked(TunnelState::Disconnected, None);
        }
    }

    fn is_current_session_expired_locked(&self) -> bool {
        let now_secs = self.clock.now_secs();
        self.meta.lock().ok().is_some_and(|meta| {
            meta.state == TunnelState::Connected
                && meta.expires_at_secs.is_some_and(|exp| now_secs >= exp)
        })
    }

    /// Check wall-clock expiry under `op_lock` and tear down if the active session has expired.
    pub fn expire_if_due(&self) -> bool {
        let Ok(_op_guard) = self.op_lock.lock() else {
            return false;
        };

        let expired_info = self.meta.lock().ok().and_then(|meta| {
            if meta.state == TunnelState::Connected
                && let Some(exp) = meta.expires_at_secs
                && self.clock.now_secs() >= exp
            {
                return Some((meta.revision, exp));
            }
            None
        });

        let Some((rev, exp)) = expired_info else {
            return false;
        };

        logging::info(&format!(
            "Configuration expired (revision={rev}, expiresAt={exp}); stopping tunnel"
        ));
        self.teardown_locked(
            TunnelState::Error,
            Some("VPN configuration expired. Please reconnect to renew.".to_owned()),
        );
        true
    }

    /// Stop any active tunnel, zeroize in-memory YAML, and unconditionally invoke `recovery.restore()`.
    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.wake_watchdog();

        let Ok(_op_guard) = self.op_lock.lock() else {
            // Even if op_lock was poisoned by a panic, still run idempotent recovery restore.
            let _ = self.recovery.restore();
            return;
        };
        logging::info("Service shutdown: stopping tunnel and restoring network state");
        self.teardown_locked(TunnelState::Disconnected, None);
    }

    fn teardown_locked(&self, final_state: TunnelState, final_error: Option<String>) {
        // Transition to Disconnecting first so concurrent status polls see accurate state.
        if let Ok(mut meta) = self.meta.lock() {
            if meta.state == TunnelState::Connected || meta.state == TunnelState::Connecting {
                meta.state = TunnelState::Disconnecting;
            }
            meta.reloading = false;
            meta.last_good_yaml = None;
            meta.expires_at_secs = None;
        }

        let active_engine = self.engine.lock().ok().and_then(|mut slot| slot.take());
        if let Some(mut engine) = active_engine
            && let Err(err) = engine.stop()
        {
            logging::warn(&format!(
                "Engine stop reported error: {}",
                logging::sanitize_message(&err)
            ));
        }

        if let Err(err) = self.recovery.restore() {
            logging::error(&format!(
                "Recovery restore reported error: {}",
                logging::sanitize_message(&err)
            ));
        }

        self.clear_session_and_wake(final_state, final_error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct FakeClock(AtomicU64);

    impl FakeClock {
        fn new_secs(secs: u64) -> Self {
            Self(AtomicU64::new(secs * 1000))
        }

        fn advance_secs(&self, delta: u64) {
            self.0.fetch_add(delta * 1000, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct MockLog {
        events: Mutex<Vec<String>>,
        fail_start_once: AtomicBool,
        fail_reload_keep_alive: AtomicBool,
        fail_reload_kill_engine: AtomicBool,
        fail_rollback_start: AtomicBool,
        fail_connected_once: AtomicBool,
        engine_up: AtomicU64,
        engine_down: AtomicU64,
        diagnostics_enabled: AtomicBool,
        on_start: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl MockLog {
        fn push(&self, event: impl Into<String>) {
            self.events.lock().unwrap().push(event.into());
        }

        fn take_events(&self) -> Vec<String> {
            std::mem::take(&mut *self.events.lock().unwrap())
        }
    }

    struct MockEngine {
        log: Arc<MockLog>,
        alive: bool,
        yaml: String,
    }

    impl EngineHandle for MockEngine {
        fn traffic(&self) -> Option<dingo_engine::stats::Traffic> {
            self.alive.then(|| {
                dingo_engine::stats::Traffic::new(
                    self.log.engine_up.load(Ordering::SeqCst),
                    self.log.engine_down.load(Ordering::SeqCst),
                )
            })
        }

        fn probe_handle(&self) -> Option<ProbeHandle> {
            None
        }

        fn reload(&mut self, yaml: &str, diagnostics: bool) -> Result<(), String> {
            self.log
                .push(format!("engine.reload(len={},diag={diagnostics})", yaml.len()));
            if self.log.fail_reload_kill_engine.swap(false, Ordering::SeqCst) {
                self.alive = false;
                return Err("simulated fatal reload crash".to_owned());
            }
            if self.log.fail_reload_keep_alive.swap(false, Ordering::SeqCst) {
                return Err("simulated invalid yaml reload".to_owned());
            }
            self.yaml = yaml.to_owned();
            self.log
                .diagnostics_enabled
                .store(diagnostics, Ordering::SeqCst);
            Ok(())
        }

        fn status(&mut self, diagnostics: bool) -> Result<serde_json::Value, String> {
            if !self.alive {
                return Err("engine stopped".to_owned());
            }
            self.log
                .diagnostics_enabled
                .store(diagnostics, Ordering::SeqCst);
            let up = self.log.engine_up.load(Ordering::SeqCst);
            let down = self.log.engine_down.load(Ordering::SeqCst);
            let conns = if diagnostics {
                serde_json::json!([{"id": "c1", "domain": "example.com"}])
            } else {
                serde_json::json!([])
            };
            Ok(serde_json::json!({
                "uploaded": up,
                "downloaded": down,
                "connections": conns,
                "flows": [{"id": "f1", "domain": "example.com"}],
                "activeTcp": 3,
                "partial": false
            }))
        }

        fn stop(&mut self) -> Result<(), String> {
            self.alive = false;
            self.log.push("engine.stop");
            Ok(())
        }
    }

    struct MockFactory(Arc<MockLog>);

    impl EngineFactory for MockFactory {
        type Engine = MockEngine;

        fn start(&self, yaml: &str, diagnostics: bool) -> Result<Self::Engine, String> {
            self.0
                .push(format!("engine.start(len={},diag={diagnostics})", yaml.len()));
            if self.0.fail_start_once.swap(false, Ordering::SeqCst) {
                return Err("simulated start failure".to_owned());
            }
            if self.0.fail_rollback_start.swap(false, Ordering::SeqCst) {
                return Err("simulated rollback start failure".to_owned());
            }
            self.0
                .diagnostics_enabled
                .store(diagnostics, Ordering::SeqCst);
            if let Some(hook) = self.0.on_start.lock().unwrap().take() {
                hook();
            }
            // Reset engine raw counters on fresh start to test service monotonicity.
            self.0.engine_up.store(0, Ordering::SeqCst);
            self.0.engine_down.store(0, Ordering::SeqCst);
            Ok(MockEngine {
                log: Arc::clone(&self.0),
                alive: true,
                yaml: yaml.to_owned(),
            })
        }
    }

    struct MockRecovery(Arc<MockLog>);

    impl RecoveryOps for MockRecovery {
        fn prepare(&self) -> Result<(), String> {
            self.0.push("recovery.prepare");
            Ok(())
        }

        fn connected(&self) -> Result<(), String> {
            self.0.push("recovery.connected");
            if self.0.fail_connected_once.swap(false, Ordering::SeqCst) {
                return Err("simulated dns apply failure".to_owned());
            }
            Ok(())
        }

        fn restore(&self) -> Result<(), String> {
            self.0.push("recovery.restore");
            Ok(())
        }
    }

    struct MockProcess {
        instance: ProcessInstanceId,
        exited: AtomicBool,
        waker: Mutex<Option<WatchdogWaker>>,
    }

    impl MockProcess {
        fn new(pid: u32, creation_time: u64) -> Arc<Self> {
            Arc::new(Self {
                instance: ProcessInstanceId { pid, creation_time },
                exited: AtomicBool::new(false),
                waker: Mutex::new(None),
            })
        }

        fn exit(&self) {
            self.exited.store(true, Ordering::Release);
            let waker = self.waker.lock().unwrap().clone();
            if let Some(w) = waker {
                w();
            }
        }
    }

    impl OwnerProcess for MockProcess {
        fn instance_id(&self) -> ProcessInstanceId {
            self.instance
        }

        fn has_exited(&self) -> bool {
            self.exited.load(Ordering::Acquire)
        }

        fn set_exit_waker(&self, waker: Option<WatchdogWaker>) {
            let should_fire = if let Some(ref w) = waker {
                if self.exited.load(Ordering::Acquire) {
                    Some(Arc::clone(w))
                } else {
                    *self.waker.lock().unwrap() = Some(Arc::clone(w));
                    if self.exited.load(Ordering::Acquire) {
                        Some(Arc::clone(w))
                    } else {
                        None
                    }
                }
            } else {
                *self.waker.lock().unwrap() = None;
                None
            };
            if let Some(w) = should_fire {
                w();
            }
        }
    }

    fn alice() -> CallerIdentity {
        CallerIdentity {
            pid: 1001,
            session_id: 1,
            user_sid: "S-1-5-21-1000".to_owned(),
            process: None,
        }
    }

    fn alice_with_proc(proc: Arc<MockProcess>) -> CallerIdentity {
        CallerIdentity {
            pid: proc.instance.pid,
            session_id: 1,
            user_sid: "S-1-5-21-1000".to_owned(),
            process: Some(proc),
        }
    }

    fn bob() -> CallerIdentity {
        CallerIdentity {
            pid: 2002,
            session_id: 2,
            user_sid: "S-1-5-21-2000".to_owned(),
            process: None,
        }
    }

    fn make_manager() -> (
        Arc<TunnelManager<MockFactory, MockRecovery, FakeClock>>,
        Arc<MockLog>,
    ) {
        let log = Arc::new(MockLog::default());
        let mgr = Arc::new(TunnelManager::new(
            MockFactory(Arc::clone(&log)),
            MockRecovery(Arc::clone(&log)),
            FakeClock::new_secs(1_700_000_000),
        ));
        (mgr, log)
    }

    #[test]
    fn resource_source_reaches_the_engine_and_is_cleared_with_the_session() {
        struct SourceFactory(MockFactory, Arc<Mutex<Vec<Option<ResourceSource>>>>);
        impl EngineFactory for SourceFactory {
            type Engine = MockEngine;
            fn start(&self, yaml: &str, diagnostics: bool) -> Result<MockEngine, String> {
                self.0.start(yaml, diagnostics)
            }
            fn set_resource_source(&self, source: Option<&ResourceSource>) -> Result<(), String> {
                self.1.lock().unwrap().push(source.cloned());
                self.0.set_resource_source(source)
            }
        }
        let log = Arc::new(MockLog::default());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mgr = TunnelManager::new(
            SourceFactory(MockFactory(Arc::clone(&log)), Arc::clone(&seen)),
            MockRecovery(Arc::clone(&log)),
            FakeClock::new_secs(1_700_000_000),
        );
        let dingo = r#"{"source":"dingo","serverUrl":"https://dingo.example","token":"tok-1"}"#;
        let send = |caller: &CallerIdentity, raw: String| mgr.handle_raw_request(caller, raw.as_bytes());

        // Nothing runs: nothing is kept.
        send(&alice(), format!(r#"{{"action":"status","resourceSource":{dingo}}}"#));
        assert!(seen.lock().unwrap().is_empty());

        let connect = format!(r#"{{"action":"connect","yaml":"v1","revision":1,"resourceSource":{dingo}}}"#);
        assert_eq!(send(&alice(), connect).state, TunnelState::Connected);
        assert_eq!(
            seen.lock().unwrap().pop().unwrap().unwrap().token.as_deref(),
            Some("tok-1")
        );

        // Another user's session cannot replace it or see the tunnel; the owner can, while running.
        log.engine_up.store(1000, Ordering::SeqCst);
        log.engine_down.store(2000, Ordering::SeqCst);
        send(&alice(), r#"{"action":"status"}"#.to_owned());
        let direct = r#"{"action":"status","resourceSource":{"source":"direct"}}"#.to_owned();
        let denied = send(&bob(), direct.clone());
        assert_eq!(denied, send(&bob(), r#"{"action":"status"}"#.to_owned()));
        assert_eq!(
            denied,
            HostResponse::error("Dingo tunnel is currently active in another Windows user session.")
        );
        assert!(seen.lock().unwrap().is_empty());
        let reply = send(&alice(), direct);
        assert_eq!((reply.state, reply.error), (TunnelState::Connected, None));
        assert_eq!(seen.lock().unwrap().pop().unwrap().unwrap().source, "direct");

        let bad = r#"{"action":"status","resourceSource":{"source":"dingo"}}"#.to_owned();
        let reply = send(&alice(), bad);
        assert_eq!(reply.state, TunnelState::Connected);
        assert!(reply.error.unwrap().contains("login token"));

        send(&alice(), r#"{"action":"disconnect"}"#.to_owned());
        assert!(!dingo_engine::resource::is_configured());
    }

    #[test]
    fn startup_cleanup_stays_disconnected_and_connect_lifecycle_works() {
        let (mgr, log) = make_manager();
        mgr.startup_cleanup().unwrap();
        assert_eq!(log.take_events(), vec!["recovery.restore"]);

        // Initially disconnected (never auto-connects after restart).
        let st = mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#);
        assert_eq!(st.state, TunnelState::Disconnected);

        // Already-expired connect rejected before touching recovery or engine.
        let expired = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"mode: rule","revision":1,"expiresAt":1699999999}"#,
        );
        assert_eq!(expired.state, TunnelState::Error);
        assert!(log.take_events().is_empty());

        // Valid connect orders prepare -> start -> connected and sets connectedAt in Unix ms.
        let conn = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"mode: rule","revision":7,"diagnostics":true,"expiresAt":1700000100}"#,
        );
        assert_eq!(conn.state, TunnelState::Connected);
        assert_eq!(conn.revision, 7);
        assert_eq!(conn.connected_at, Some(1_700_000_000_000));
        assert_eq!(
            log.take_events(),
            vec![
                "recovery.prepare",
                "engine.start(len=10,diag=true)",
                "recovery.connected"
            ]
        );

        // Status forwards telemetry, diagnostics, and renews expiry on matching revision.
        log.engine_up.store(1000, Ordering::SeqCst);
        log.engine_down.store(2000, Ordering::SeqCst);
        let st = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"status","diagnostics":true,"revision":7,"expiresAt":1700000500}"#,
        );
        assert_eq!(st.state, TunnelState::Connected);
        assert_eq!(st.uploaded, 1000);
        assert_eq!(st.downloaded, 2000);
        assert_eq!(st.active_tcp, 3);
        assert_eq!(st.connections.len(), 1);
        assert_eq!(st.flows.len(), 1);

        log.engine_down.store(3000, Ordering::SeqCst);
        let sample = mgr.handle_raw_request(&alice(), br#"{"action":"traffic"}"#);
        assert_eq!((sample.uploaded, sample.downloaded), (1000, 3000));
        assert_eq!(mgr.meta.lock().unwrap().traffic.totals(), (1000, 2000));
        assert_eq!(sample.connected_at, conn.connected_at);
        assert!(sample.sampled_at.is_some());
        assert!(sample.connections.is_empty() && sample.flows.is_empty());
        assert!(log.diagnostics_enabled.load(Ordering::SeqCst));
        let probe = br#"{"action":"probe","probe":{"id":"a","revision":1,"kind":"health"}}"#;
        // The mock has no real engine to probe; another user's caller learns nothing more.
        let inactive = mgr.handle_raw_request(&alice(), probe);
        assert_eq!(inactive.error.as_deref(), Some("inactive"));
        let refused = mgr.handle_raw_request(&bob(), probe);
        assert_eq!(refused.error.as_deref(), Some("failed"));
        assert_eq!(refused.probe_result, None);
        // A status read holding the engine for a moment is not a running probe.
        thread::scope(|scope| {
            let reading = mgr.engine.lock().unwrap();
            let waiting = scope.spawn(|| mgr.handle_raw_request(&alice(), probe).error);
            thread::sleep(Duration::from_millis(50));
            drop(reading);
            assert_eq!(waiting.join().unwrap().as_deref(), Some("inactive"));
        });

        let denied = mgr.handle_raw_request(&bob(), br#"{"action":"traffic"}"#);
        assert!(denied.sampled_at.is_none());

        // Different Windows user session is denied and never sees Alice's flows/connections.
        let denied = mgr.handle_raw_request(&bob(), br#"{"action":"status","diagnostics":true}"#);
        assert_eq!(denied.state, TunnelState::Error);
        assert!(denied.connections.is_empty());
        assert!(denied.flows.is_empty());

        // Advance past old deadline (100s) but before renewed deadline (500s): still connected!
        mgr.clock.advance_secs(200);
        assert!(!mgr.expire_if_due());

        // Advance past renewed deadline: expires cleanly and calls stop + restore.
        mgr.clock.advance_secs(300);
        let expired = mgr.handle_raw_request(&alice(), br#"{"action":"traffic"}"#);
        assert!(expired.sampled_at.is_none());
        assert!(mgr.expire_if_due());
        assert_eq!(log.take_events(), vec!["engine.stop", "recovery.restore"]);
        let after_exp = mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#);
        assert_eq!(after_exp.state, TunnelState::Error);
        assert_eq!(
            after_exp.error.as_deref(),
            Some("VPN configuration expired. Please reconnect to renew.")
        );
    }

    #[test]
    fn reload_preserves_last_good_on_error_and_rolls_back_on_engine_crash() {
        let (mgr, log) = make_manager();
        let conn = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"good-v1","revision":1,"diagnostics":false,"expiresAt":1700001000}"#,
        );
        assert_eq!(conn.state, TunnelState::Connected);
        log.take_events();

        log.engine_up.store(500, Ordering::SeqCst);
        log.engine_down.store(900, Ordering::SeqCst);
        let _ = mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#);

        // Case 1: Reload fails while engine stays alive -> keeps revision 1 and reports error.
        log.fail_reload_keep_alive.store(true, Ordering::SeqCst);
        let bad1 = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"reload","yaml":"broken-v2","revision":2,"diagnostics":true}"#,
        );
        assert_eq!(bad1.state, TunnelState::Connected);
        assert_eq!(bad1.revision, 1);
        assert!(bad1.error.is_some());
        assert_eq!(bad1.uploaded, 500);
        assert_eq!(bad1.downloaded, 900);

        // Case 2: Reload crashes engine -> rolls back to last-good `good-v1`, keeps counters monotonic!
        log.take_events();
        log.fail_reload_kill_engine.store(true, Ordering::SeqCst);
        let bad2 = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"reload","yaml":"crash-v3","revision":3,"diagnostics":true}"#,
        );
        assert_eq!(bad2.state, TunnelState::Connected);
        assert_eq!(bad2.revision, 1);
        assert!(bad2.error.as_deref().unwrap().contains("previous configuration restored"));
        assert_eq!(bad2.uploaded, 500);
        assert_eq!(bad2.downloaded, 900);
        assert_eq!(
            log.take_events(),
            vec![
                "engine.reload(len=8,diag=true)",
                "engine.stop",
                "engine.start(len=7,diag=false)",
                "recovery.connected"
            ]
        );

        // New bytes after rollback add monotonically onto 500/900.
        log.engine_up.store(25, Ordering::SeqCst);
        log.engine_down.store(75, Ordering::SeqCst);
        let st = mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#);
        assert_eq!(st.uploaded, 525);
        assert_eq!(st.downloaded, 975);
        assert_eq!(st.connected_at, conn.connected_at);

        // Case 3: Reload AND rollback both fail -> full teardown + restore + Error state.
        log.take_events();
        log.fail_reload_kill_engine.store(true, Ordering::SeqCst);
        log.fail_rollback_start.store(true, Ordering::SeqCst);
        let fatal = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"reload","yaml":"fatal-v4","revision":4}"#,
        );
        assert_eq!(fatal.state, TunnelState::Error);
        assert!(fatal.error.as_deref().unwrap().contains("rollback failed"));
        assert!(log.take_events().contains(&"recovery.restore".to_owned()));
    }

    #[test]
    fn connect_failure_and_shutdown_always_restore_recovery() {
        let (mgr, log) = make_manager();

        // Engine start fails -> recovery.restore runs.
        log.fail_start_once.store(true, Ordering::SeqCst);
        let res = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"mode: rule","revision":1}"#,
        );
        assert_eq!(res.state, TunnelState::Error);
        assert_eq!(
            log.take_events(),
            vec![
                "recovery.prepare",
                "engine.start(len=10,diag=false)",
                "recovery.restore"
            ]
        );

        // recovery.connected fails -> engine.stop + recovery.restore run.
        log.fail_connected_once.store(true, Ordering::SeqCst);
        let res = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"mode: rule","revision":2}"#,
        );
        assert_eq!(res.state, TunnelState::Error);
        assert_eq!(
            log.take_events(),
            vec![
                "recovery.prepare",
                "engine.start(len=10,diag=false)",
                "recovery.connected",
                "engine.stop",
                "recovery.restore"
            ]
        );

        // Connect succeeds, then service shutdown stops engine and calls restore.
        let res = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"mode: rule","revision":3}"#,
        );
        assert_eq!(res.state, TunnelState::Connected);
        log.take_events();

        mgr.shutdown();
        assert_eq!(log.take_events(), vec!["engine.stop", "recovery.restore"]);
    }

    #[test]
    fn reload_with_expired_candidate_preserves_non_expired_active_session() {
        let (mgr, log) = make_manager();
        let conn = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"live-v1","revision":5,"diagnostics":false,"expiresAt":1700000500}"#,
        );
        assert_eq!(conn.state, TunnelState::Connected);
        log.take_events();

        // Reload with already-expired candidate leaves live session connected on revision 5.
        let bad = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"reload","yaml":"stale-v6","revision":6,"expiresAt":1699999000}"#,
        );
        assert_eq!(bad.state, TunnelState::Connected);
        assert_eq!(bad.revision, 5);
        assert_eq!(bad.error.as_deref(), Some("VPN configuration has expired."));
        assert!(log.take_events().is_empty());

        // Connecting while already connected routes through reload and updates revision.
        let ok = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"fresh-v6","revision":6,"diagnostics":true,"expiresAt":1700000900}"#,
        );
        assert_eq!(ok.state, TunnelState::Connected);
        assert_eq!(ok.revision, 6);
        assert!(ok.error.is_none());
        assert_eq!(
            log.take_events(),
            vec!["engine.reload(len=8,diag=true)", "recovery.connected"]
        );
    }

    #[test]
    fn status_renewal_ignores_mismatched_revision_and_does_not_shorten_deadline() {
        let (mgr, _log) = make_manager();
        let conn = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"connect","yaml":"live","revision":10,"expiresAt":1700000200}"#,
        );
        assert_eq!(conn.state, TunnelState::Connected);

        // Wrong revision: ignored.
        let _ = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"status","revision":99,"expiresAt":1700009999}"#,
        );
        // Matching revision with shorter deadline: ignored.
        let _ = mgr.handle_raw_request(
            &alice(),
            br#"{"action":"status","revision":10,"expiresAt":1700000050}"#,
        );

        // Advance 100s (past 50s, before 200s): still connected.
        mgr.clock.advance_secs(100);
        assert!(!mgr.expire_if_due());

        // Advance another 100s (reaches 200s): expires (proving rev 99 didn't extend it).
        mgr.clock.advance_secs(100);
        assert!(mgr.expire_if_due());
    }

    fn wait_for_state(
        mgr: &TunnelManager<MockFactory, MockRecovery, FakeClock>,
        caller: &CallerIdentity,
        expected: TunnelState,
    ) -> HostResponse {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let st = mgr.handle_raw_request(caller, br#"{"action":"status"}"#);
            if st.state == expected {
                return st;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for state {expected:?}, last={st:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn owner_process_exit_disconnects_and_restores_via_watchdog() {
        let (mgr, log) = make_manager();
        let watchdog = mgr.start_watchdog();
        assert!(watchdog.is_active());
        // Duplicate start_watchdog is a no-op (no leaked thread).
        let dup = mgr.start_watchdog();
        assert!(!dup.is_active());
        dup.join().unwrap();

        let proc_a = MockProcess::new(4001, 10_000);
        let caller_a = alice_with_proc(Arc::clone(&proc_a));
        let conn = mgr.handle_raw_request(
            &caller_a,
            br#"{"action":"connect","yaml":"mode: rule","revision":1}"#,
        );
        assert_eq!(conn.state, TunnelState::Connected);
        log.take_events();

        // While owner is alive (e.g. GUI hidden to tray), tunnel stays connected with no polling.
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            mgr.handle_raw_request(&caller_a, br#"{"action":"status"}"#)
                .state,
            TunnelState::Connected
        );

        // Simulate crash / Task Manager termination of Dingo.exe.
        proc_a.exit();
        let after = wait_for_state(&mgr, &alice(), TunnelState::Disconnected);
        assert!(after.error.is_none());
        assert_eq!(log.take_events(), vec!["engine.stop", "recovery.restore"]);

        // Waker was cleared after teardown.
        assert!(proc_a.waker.lock().unwrap().is_none());

        mgr.shutdown();
        watchdog.join().unwrap();
    }

    #[test]
    fn owner_exit_before_or_during_connect_aborts_and_restores() {
        let (mgr, log) = make_manager();

        // Already exited before connect -> ignored without starting engine or preparing recovery.
        let dead = MockProcess::new(4010, 1);
        dead.exit();
        let res = mgr.handle_raw_request(
            &alice_with_proc(dead),
            br#"{"action":"connect","yaml":"mode: rule","revision":1}"#,
        );
        assert_eq!(res.state, TunnelState::Disconnected);
        assert!(log.take_events().is_empty());

        // Exits mid-connect during Engine::start -> stops engine, restores recovery, leaves Disconnected.
        let dying = MockProcess::new(4011, 2);
        let dying_clone = Arc::clone(&dying);
        *log.on_start.lock().unwrap() = Some(Box::new(move || dying_clone.exit()));
        let res = mgr.handle_raw_request(
            &alice_with_proc(dying),
            br#"{"action":"connect","yaml":"mode: rule","revision":2}"#,
        );
        assert_eq!(res.state, TunnelState::Disconnected);
        assert_eq!(
            log.take_events(),
            vec![
                "recovery.prepare",
                "engine.start(len=10,diag=false)",
                "engine.stop",
                "recovery.restore"
            ]
        );
        assert_eq!(
            mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#)
                .state,
            TunnelState::Disconnected
        );
    }

    #[test]
    fn stale_watchdog_gen_and_pid_reuse_cannot_kill_new_session() {
        let (mgr, log) = make_manager();
        let watchdog = mgr.start_watchdog();

        let proc_old = MockProcess::new(5000, 100);
        let c1 = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_old)),
            br#"{"action":"connect","yaml":"v1","revision":1}"#,
        );
        assert_eq!(c1.state, TunnelState::Connected);
        let old_gen = mgr.active_session_gen().unwrap();

        // Normal exit: disconnect before process exits -> single teardown, no double restore.
        log.take_events();
        let disc = mgr.handle_raw_request(&alice(), br#"{"action":"disconnect"}"#);
        assert_eq!(disc.state, TunnelState::Disconnected);
        assert_eq!(log.take_events(), vec!["engine.stop", "recovery.restore"]);
        proc_old.exit();

        // OS reuses PID 5000 for a brand-new Dingo.exe instance (different creation_time).
        let proc_new = MockProcess::new(5000, 200);
        let caller_new = alice_with_proc(Arc::clone(&proc_new));
        let c2 = mgr.handle_raw_request(
            &caller_new,
            br#"{"action":"connect","yaml":"v2","revision":2}"#,
        );
        assert_eq!(c2.state, TunnelState::Connected);
        let new_gen = mgr.active_session_gen().unwrap();
        assert_ne!(old_gen, new_gen);
        log.take_events();

        // Stale watchdog notifications for old_gen AND even new_gen (while proc_new is alive) are ignored.
        assert!(!mgr.disconnect_if_owner_exited(old_gen));
        assert!(!mgr.disconnect_if_owner_exited(new_gen));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(
            mgr.handle_raw_request(&caller_new, br#"{"action":"status"}"#)
                .state,
            TunnelState::Connected
        );
        assert!(log.take_events().is_empty());

        mgr.shutdown();
        watchdog.join().unwrap();
    }

    #[test]
    fn secondary_status_exit_preserves_owner_and_secondary_connect_transfers_ownership() {
        let (mgr, log) = make_manager();
        let watchdog = mgr.start_watchdog();

        let proc_a = MockProcess::new(6001, 1);
        let proc_b = MockProcess::new(6002, 2);
        let proc_c = MockProcess::new(6003, 3);

        let c1 = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_a)),
            br#"{"action":"connect","yaml":"v1","revision":1}"#,
        );
        assert_eq!(c1.state, TunnelState::Connected);
        let gen_a = mgr.active_session_gen().unwrap();

        // Secondary instance B polls status and exits -> must NOT kill A's tunnel.
        let st_b = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_b)),
            br#"{"action":"status"}"#,
        );
        assert_eq!(st_b.state, TunnelState::Connected);
        proc_b.exit();
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            mgr.handle_raw_request(&alice_with_proc(Arc::clone(&proc_a)), br#"{"action":"status"}"#)
                .state,
            TunnelState::Connected
        );

        // Same-user, same-session instance C connects/reloads -> transfers ownership to C.
        log.take_events();
        let c2 = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_c)),
            br#"{"action":"connect","yaml":"v2","revision":2}"#,
        );
        assert_eq!(c2.state, TunnelState::Connected);
        let gen_c = mgr.active_session_gen().unwrap();
        assert_ne!(gen_a, gen_c);
        assert!(proc_a.waker.lock().unwrap().is_none());

        // Old owner A exiting does NOT kill C's tunnel.
        proc_a.exit();
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            mgr.handle_raw_request(&alice_with_proc(Arc::clone(&proc_c)), br#"{"action":"status"}"#)
                .state,
            TunnelState::Connected
        );

        // New owner C exiting DOES kill the tunnel.
        proc_c.exit();
        wait_for_state(&mgr, &alice(), TunnelState::Disconnected);

        mgr.shutdown();
        watchdog.join().unwrap();
    }

    #[test]
    fn connect_replaces_dead_owner_before_watchdog_and_enforces_cross_session_isolation() {
        let (mgr, log) = make_manager();
        // Intentionally do NOT start watchdog so we test synchronous race handling.

        let proc_a = MockProcess::new(7001, 1);
        let c1 = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_a)),
            br#"{"action":"connect","yaml":"v1","revision":1}"#,
        );
        assert_eq!(c1.state, TunnelState::Connected);

        // Same user SID in a different Windows session is denied while owner A is alive.
        let alice_other_session = CallerIdentity {
            pid: 7002,
            session_id: 9,
            user_sid: "S-1-5-21-1000".to_owned(),
            process: None,
        };
        assert_eq!(
            mgr.handle_raw_request(&alice_other_session, br#"{"action":"status"}"#)
                .state,
            TunnelState::Error
        );
        assert_eq!(
            mgr.handle_raw_request(&bob(), br#"{"action":"disconnect"}"#)
                .state,
            TunnelState::Error
        );

        // Owner A crashes before watchdog runs; fresh connect tears down dead session and connects cleanly.
        proc_a.exit();
        log.take_events();
        let proc_b = MockProcess::new(7003, 2);
        let c2 = mgr.handle_raw_request(
            &alice_with_proc(Arc::clone(&proc_b)),
            br#"{"action":"connect","yaml":"v2","revision":2}"#,
        );
        assert_eq!(c2.state, TunnelState::Connected);
        assert_eq!(c2.revision, 2);
        assert_eq!(
            log.take_events(),
            vec![
                "engine.stop",
                "recovery.restore",
                "recovery.prepare",
                "engine.start(len=2,diag=false)",
                "recovery.connected"
            ]
        );

        // Status from same user after B crashes (with no watchdog) also cleans up synchronously.
        proc_b.exit();
        log.take_events();
        let st = mgr.handle_raw_request(&alice(), br#"{"action":"status"}"#);
        assert_eq!(st.state, TunnelState::Disconnected);
        assert_eq!(log.take_events(), vec!["engine.stop", "recovery.restore"]);
    }
}
