//! Core iOS Packet Tunnel Extension control-plane engine (`dingo-tunnel-control`).
//!
//! Orchestrates:
//! - Fresh & offline-verified signed config preparation (`prepare_start_config`) for both
//!   app-initiated and iOS Settings / On-Demand tunnel starts.
//! - Exclusive `/v1/events` WebSocket ownership via atomic App Group `WsLease` so the iOS App and
//!   Packet Tunnel Extension NEVER compete for WebSockets.
//! - Live `config.updated` push handling reusing `dingo_core`'s exact Ed25519 signature,
//!   expiration, device-ID, and anti-rollback verification, plus truthful `config.applied` /
//!   `config.failed` reporting.
//! - Immediate session revocation (`session.revoked` & HTTP 401): wipes shared Keychain token &
//!   config, publishes a revoked `SessionEpoch` to the App Group, and terminates the tunnel.
//! - Cross-process logout / account-switch / server-switch detection via `SessionEpoch`, operator
//!   override file, and shared Keychain token verification.
//! - Proactive config renewal and hard expiration enforcement.
//! - Managed connection samples, authenticated live watches, aggregate heartbeats, 35-day local `HourlyTracker` persistence
//!   in App Group, and opt-in `POST /v1/reports` flushing with bounded shutdown teardown (`<= 2.5s`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use dingo_core::runtime_log::{LogEvent, RuntimeLog};
use dingo_core::api::{ApiError, ControlApi, UreqApiClient};
use dingo_core::config::{
    OperatorConfig, OperatorConfigState, resolve_default_operator_config, revalidate_cached_config,
    validate_config_response,
};
use dingo_core::coordination::{
    SessionEpoch, SessionEpochLock, SharedCoordinationStore, WS_LEASE_HEARTBEAT_MS, WS_LEASE_TTL_MS,
};
use dingo_core::operator::resolve_effective_operator;
use dingo_core::probe::{ProbeKind, ProbeRequest, ProbeRow};
use dingo_core::service::realtime::{
    ClientEvent, PROBE_CAPABILITIES, RealtimeConfig, ServerEvent, WsConnectOutcome,
    build_connections_event,
    build_events_ws_url, build_platform_tls_config, close_ws_best_effort, compute_backoff,
    connect_events_ws_with_timeout, flush_ws, parse_server_event, resolve_initial_device_info,
    send_ws_ping, send_ws_text,
};
use dingo_core::service::{
    Clock, EXPIRY_REFRESH_LEAD_SECS, MAX_PENDING_REPORTS, REPORT_FLUSH_RETRY_MS,
    REPORT_INTERVAL_MS, SYNC_INTERVAL_MS, SYNC_RETRY_BACKOFF_MS, SystemClock, build_diagnostic_batches,
};
use dingo_core::storage::{
    FileOperatorOverrideStore, FileStateStore, OperatorOverrideStore, PersistedState,
    ResourceSourceStore, SecretStore, StateStore, StorageScope, default_secret_store, normalize_ios_app_bundle_id,
};
use dingo_core::telemetry::{HourlyTracker, TrafficDeltaTracker};
use dingo_core::types::{
    ConfigFailure, ConfigReason, ConfigResource, ConfigStage, ControlPlaneStatus, ControlRequestId,
    EngineResourceSource, HostResourceSource, HostResponse, TrafficReport, TunnelState,
    VerifiedConfig,
};

/// Termination reason code: session revoked by server (HTTP 401 or WS `session.revoked`).
pub const REASON_REVOKED: u32 = 1;
/// Termination reason code: signed configuration expired and could not be renewed.
pub const REASON_EXPIRED: u32 = 2;
/// Termination reason code: user logged out or switched servers in the App.
pub const REASON_LOGGED_OUT_OR_SWITCHED: u32 = 3;

const DEFAULT_MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_millis(1800);
const DEFAULT_SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_millis(700);
const DEFAULT_SHUTDOWN_FLUSH_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);

/// Aggregate-only engine stats snapshot read from `DingoPacketTunnelProvider`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineStats {
    pub state: TunnelState,
    pub uploaded: u64,
    pub downloaded: u64,
    pub connected_at_ms: u64,
    pub revision: u64,
    pub active_tcp: u64,
    pub session_epoch: u64,
}

impl EngineStats {
    pub fn tunnel_state_from_u8(code: u8) -> TunnelState {
        match code {
            0 => TunnelState::Disconnected,
            1 => TunnelState::Connecting,
            2 => TunnelState::Connected,
            3 => TunnelState::Disconnecting,
            _ => TunnelState::Error,
        }
    }
}

/// Abstract bridge from `TunnelControlEngine` into `DingoPacketTunnelProvider` (or test fake).
pub trait TunnelProviderAdapter: Send + Sync {
    /// Fast, lock-safe aggregate stats read.
    fn get_stats(&self) -> Option<EngineStats>;

    /// Read one bounded engine page under the owning tunnel epoch.
    fn control_snapshot(&self, _epoch: u64, _live: bool) -> Option<HostResponse> {
        None
    }

    /// Whether [`Self::probe`] is implemented; advertised to the server.
    fn supports_probe(&self) -> bool {
        false
    }

    /// Run one fixed diagnostic on the engine. Blocks, on a thread of its own, and must bound
    /// its own runtime without holding locks that stats, reload or stop need. Errors are
    /// [`dingo_core::probe::PROBE_ERRORS`].
    fn probe(&self, _epoch: u64, _request: &ProbeRequest) -> Result<Vec<ProbeRow>, &'static str> {
        Err("unsupported")
    }

    /// Apply a freshly verified signed YAML configuration (live reload).
    /// App IPC diagnostics are independent of managed worker collection.
    fn reload_config(&self, yaml: &str, revision: u64, expires_at_secs: u64) -> Result<(), String>;

    /// Hand the engine the source of its next rule-set and geodata downloads.
    fn set_resource_source(&self, _source: &HostResourceSource) -> Result<(), String> {
        Ok(())
    }

    /// Renew expiry timestamp on the running engine when YAML/revision did not change.
    fn renew_expiry(&self, revision: u64, expires_at_secs: u64) -> bool;

    /// Trigger asynchronous tunnel teardown on revocation, expiry, or logout/server switch.
    /// Must return promptly without calling `stop()` synchronously.
    fn terminate_tunnel(&self, reason_code: u32, reason: &str);
}

/// Factory opening a scoped `SecretStore` for a resolved `StorageScope`.
pub trait SecretStoreFactory: Send + Sync {
    fn open(&self, scope: &StorageScope) -> Arc<dyn SecretStore>;
}

/// Production secret-store factory using `dingo_core::storage::default_secret_store`
/// (which on iOS always uses `IosKeychainSecretStore` via `DingoSharedKeychain.m`).
pub struct PlatformSecretStoreFactory {
    data_dir: PathBuf,
}

impl PlatformSecretStoreFactory {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }
}

impl SecretStoreFactory for PlatformSecretStoreFactory {
    fn open(&self, scope: &StorageScope) -> Arc<dyn SecretStore> {
        Arc::from(default_secret_store(self.data_dir.clone(), scope.clone()))
    }
}

/// Configuration for `TunnelControlEngine`.
#[derive(Debug, Clone)]
pub struct TunnelControlConfigInput {
    /// Resolved shared data directory (`<app_group_dir>/dingo`).
    pub data_dir: PathBuf,
    /// Canonical shared app bundle ID (e.g. `net.xvv.dingo.ios`).
    pub app_bundle_id: String,
    /// Optional embedded default server URL (ONLY from Info.plist `DingoServerURL`).
    pub default_server_url: Option<String>,
    /// Optional embedded default server key (ONLY from Info.plist `DingoServerKey`).
    pub default_server_key: Option<String>,
    /// Optional product version string (from Info.plist `DingoProductVersion`).
    pub product_version: Option<String>,
}

/// Runtime timing parameters (production uses `ControlTiming::default()`; tests override shorter
/// intervals for fast, deterministic verification).
#[derive(Debug, Clone)]
pub struct ControlTiming {
    pub realtime: RealtimeConfig,
    pub lease_heartbeat_interval: Duration,
    pub monitor_interval: Duration,
    pub sync_interval: Duration,
    pub sync_retry_backoff: Duration,
    pub report_interval: Duration,
    pub report_flush_retry: Duration,
    pub stop_timeout: Duration,
    pub shutdown_flush_timeout: Duration,
}

impl Default for ControlTiming {
    fn default() -> Self {
        Self {
            realtime: RealtimeConfig::default(),
            lease_heartbeat_interval: Duration::from_millis(WS_LEASE_HEARTBEAT_MS),
            monitor_interval: DEFAULT_MONITOR_INTERVAL,
            sync_interval: Duration::from_millis(SYNC_INTERVAL_MS),
            sync_retry_backoff: Duration::from_millis(SYNC_RETRY_BACKOFF_MS),
            report_interval: Duration::from_millis(REPORT_INTERVAL_MS),
            report_flush_retry: Duration::from_millis(REPORT_FLUSH_RETRY_MS),
            stop_timeout: DEFAULT_STOP_TIMEOUT,
            shutdown_flush_timeout: DEFAULT_SHUTDOWN_FLUSH_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WorkerSignal {
    wake_seq: u64,
    heartbeat_seq: u64,
    shutdown: bool,
}

#[derive(Debug, Default)]
struct ActiveReportInterval {
    connected_at_ms: u64,
    interval_started_at_ms: u64,
    reported_uploaded: u64,
    reported_downloaded: u64,
    observed_uploaded: u64,
    observed_downloaded: u64,
    revision: u64,
}

struct SessionRuntime {
    session_id: String,
    operator: OperatorConfig,
    scope_fp: String,
    token: String,
    account: String,
    state_store: Arc<dyn StateStore>,
    secret_store: Arc<dyn SecretStore>,
    persisted: PersistedState,
    cached_config: Option<VerifiedConfig>,
    active_revision: u64,
    active_expires_at_secs: u64,
    initial_epoch: Option<SessionEpoch>,
    last_sync_attempt_ms: Option<u64>,
    last_report_flush_ms: Option<u64>,
    traffic_tracker: Option<TrafficDeltaTracker>,
    hourly_tracker: HourlyTracker,
    active_interval: Option<ActiveReportInterval>,
    has_observed_stats: bool,
    diagnostics_task: Option<JoinHandle<()>>,
    // Exclude connections opened while collection was off, including still-active flows.
    diagnostics_since_ms: Option<u64>,
}

impl SessionRuntime {
    // The app owns preferences. Always read them under the shared epoch lock before
    // a worker write so a late config response or report ack cannot undo an opt-out.
    fn refresh_preferences(&mut self, _lock: &SessionEpochLock<'_>, now_ms: u64) -> bool {
        let Ok(disk) = self.state_store.load() else {
            self.diagnostics_since_ms = None;
            return false;
        };
        if disk.account.as_deref() != Some(self.account.as_str())
            || disk.device_id != self.persisted.device_id
        {
            self.diagnostics_since_ms = None;
            return false;
        }
        self.persisted.min_revision = self.persisted.min_revision.max(disk.min_revision);
        self.persisted.reporting = disk.reporting;
        if !disk.reporting {
            self.active_interval = None;
            self.persisted.pending_reports.clear();
        }
        self.persisted.diagnostics_auto = disk.diagnostics_auto;
        self.persisted.diagnostics_opt_out = disk.diagnostics_opt_out;
        if disk.diagnostics_auto && !disk.diagnostics_opt_out {
            self.diagnostics_since_ms.get_or_insert(now_ms);
        } else {
            self.diagnostics_since_ms = None;
        }
        true
    }

    fn owns_epoch(&self, epoch: u64) -> bool {
        self.initial_epoch.as_ref().map_or(0, |ep| ep.epoch) == epoch
    }
}

struct WorkerCompletion {
    done: Mutex<bool>,
    condvar: Condvar,
}

impl WorkerCompletion {
    fn new() -> Self {
        Self {
            done: Mutex::new(false),
            condvar: Condvar::new(),
        }
    }

    fn mark_done(&self) {
        if let Ok(mut d) = self.done.lock() {
            *d = true;
            self.condvar.notify_all();
        }
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let Ok(mut d) = self.done.lock() else {
            return false;
        };
        let deadline = Instant::now() + timeout;
        while !*d {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            match self.condvar.wait_timeout(d, remaining) {
                Ok((next, _)) => d = next,
                Err(_) => return false,
            }
        }
        true
    }
}

struct RunningWorker {
    session_id: String,
    signal_tx: watch::Sender<WorkerSignal>,
    completion: Arc<WorkerCompletion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigSyncResult {
    Applied {
        revision: u64,
        expires_at_secs: u64,
        changed: bool,
    },
    Failed {
        revision: u64,
        message: String,
        failure: ConfigFailure,
    },
    Stale,
    Revoked,
    Shutdown,
}

/// Resolved storage context for one operator scope.
struct ResolvedContext {
    operator: OperatorConfig,
    scope_fp: String,
    state_store: Arc<dyn StateStore>,
    secret_store: Arc<dyn SecretStore>,
}

/// Standalone control-plane engine used inside the iOS Packet Tunnel Extension.
pub struct TunnelControlEngine {
    config: TunnelControlConfigInput,
    provider: Arc<dyn TunnelProviderAdapter>,
    api: Arc<dyn ControlApi>,
    shutdown_api: Arc<dyn ControlApi>,
    secret_factory: Arc<dyn SecretStoreFactory>,
    clock: Arc<dyn Clock>,
    timing: ControlTiming,
    coordination: SharedCoordinationStore,
    op_lock: Mutex<()>,
    session: Mutex<Option<SessionRuntime>>,
    /// What the engine was last given.
    resource_source: Mutex<Option<EngineResourceSource>>,
    worker: Mutex<Option<RunningWorker>>,
    probe_running: AtomicBool,
    shutdown: AtomicBool,
    terminated: AtomicBool,
    runtime_log: RuntimeLog,
    /// Last engine state seen by the monitor, to log changes only.
    logged_state: Mutex<Option<TunnelState>>,
}

struct ProbeSlot<'a>(&'a AtomicBool);

impl Drop for ProbeSlot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

type ProbeOutcome = Result<Vec<ProbeRow>, &'static str>;

const STALE_SESSION: &str = "Stale session epoch. Tunnel control state changed.";

impl TunnelControlEngine {
    /// Construct a production engine for the iOS Packet Tunnel Extension.
    pub fn new_production(
        config: TunnelControlConfigInput,
        provider: Arc<dyn TunnelProviderAdapter>,
    ) -> Arc<Self> {
        if let Some(ver) = config.product_version.as_deref() {
            dingo_core::set_runtime_product_version(ver);
        }
        let timing = ControlTiming::default();
        let api: Arc<dyn ControlApi> = Arc::new(UreqApiClient::new());
        let shutdown_api: Arc<dyn ControlApi> = Arc::new(UreqApiClient::with_timeouts(
            DEFAULT_SHUTDOWN_FLUSH_CONNECT_TIMEOUT,
            timing.shutdown_flush_timeout,
        ));
        let secret_factory: Arc<dyn SecretStoreFactory> =
            Arc::new(PlatformSecretStoreFactory::new(config.data_dir.clone()));
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Self::new_with_deps(
            config,
            provider,
            api,
            shutdown_api,
            secret_factory,
            clock,
            timing,
        )
    }

    /// Construct an engine with explicit dependencies for deterministic unit & integration tests.
    pub fn new_with_deps(
        mut config: TunnelControlConfigInput,
        provider: Arc<dyn TunnelProviderAdapter>,
        api: Arc<dyn ControlApi>,
        shutdown_api: Arc<dyn ControlApi>,
        secret_factory: Arc<dyn SecretStoreFactory>,
        clock: Arc<dyn Clock>,
        timing: ControlTiming,
    ) -> Arc<Self> {
        config.app_bundle_id = normalize_ios_app_bundle_id(&config.app_bundle_id);
        let coordination = SharedCoordinationStore::new(&config.data_dir);
        Arc::new(Self {
            config,
            provider,
            api,
            shutdown_api,
            secret_factory,
            clock,
            timing,
            coordination,
            op_lock: Mutex::new(()),
            session: Mutex::new(None),
            resource_source: Mutex::new(None),
            worker: Mutex::new(None),
            probe_running: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            runtime_log: RuntimeLog::default(),
            logged_state: Mutex::new(None),
            terminated: AtomicBool::new(false),
        })
    }

    pub fn coordination(&self) -> &SharedCoordinationStore {
        &self.coordination
    }

    fn resolve_operator_state(&self) -> Result<OperatorConfig, String> {
        let override_store =
            FileOperatorOverrideStore::new(self.config.data_dir.clone(), &self.config.app_bundle_id);
        // Embedded defaults on iOS come ONLY from Info.plist fields passed in config (never
        // compile-time desktop env defaults).
        let default_state = resolve_default_operator_config(
            self.config.default_server_url.as_deref(),
            self.config.default_server_key.as_deref(),
            None,
            None,
        );
        let resolved = resolve_effective_operator(override_store.load(), default_state);
        match resolved.state {
            OperatorConfigState::Configured(op) => Ok(op),
            OperatorConfigState::Unconfigured(msg) | OperatorConfigState::Misconfigured(msg) => {
                Err(msg)
            }
        }
    }

    fn resolve_context(&self) -> Result<ResolvedContext, String> {
        let operator = self.resolve_operator_state()?;
        let scope_fp = operator.scope_fingerprint();
        let state = OperatorConfigState::Configured(operator.clone());
        let scope = StorageScope::new(self.config.app_bundle_id.clone(), &state);
        let state_store: Arc<dyn StateStore> =
            Arc::new(FileStateStore::new_scoped(self.config.data_dir.clone(), &scope));
        let secret_store = self.secret_factory.open(&scope);
        Ok(ResolvedContext {
            operator,
            scope_fp,
            state_store,
            secret_store,
        })
    }

    /// Load and strictly verify a fresh (or verified offline cached) signed configuration for
    /// `startTunnelWithOptions:` — essential for iOS Settings / On-Demand starts where `options`
    /// has no inline YAML.
    pub fn prepare_start_config(&self, force_refresh: bool) -> Result<VerifiedConfig, String> {
        self.prepare_for_epoch(force_refresh, 0)
    }

    /// Give the engine this device's resource source, with the shared login token when it needs
    /// one. Call before validating or starting a configuration.
    pub fn apply_resource_source(&self) -> Result<(), String> {
        let ctx = self.resolve_context()?;
        let token = ctx
            .secret_store
            .get_token()?
            .ok_or_else(|| "Not signed in. Please open the Dingo app to sign in.".to_owned())?;
        let source = ResourceSourceStore::new(&self.config.data_dir)
            .load()
            .unwrap_or_default();
        self.give_resource_source(source, &ctx.operator.api_url, &token)
    }

    /// The app saves a changed setting in the App Group. Pick it up for the next download; the
    /// token cannot change here, because a new login ends this session.
    fn refresh_resource_source(&self, session_id: &str) {
        let Ok(source) = ResourceSourceStore::new(&self.config.data_dir).load() else {
            return;
        };
        if self.resource_source.lock().is_ok_and(|last| *last == Some(source)) {
            return;
        }
        if let Some((server_url, token)) = self.session_ws_target(session_id) {
            let _ = self.give_resource_source(source, &server_url, &token);
        }
    }

    fn give_resource_source(
        &self,
        source: EngineResourceSource,
        server_url: &str,
        token: &str,
    ) -> Result<(), String> {
        self.provider
            .set_resource_source(&HostResourceSource::new(source, server_url, token))?;
        if let Ok(mut last) = self.resource_source.lock() {
            *last = Some(source);
        }
        Ok(())
    }

    fn is_context_current(
        &self,
        lock: &SessionEpochLock<'_>,
        initial: &Option<SessionEpoch>,
        ctx: &ResolvedContext,
        token: &str,
    ) -> bool {
        if &lock.read() != initial {
            return false;
        }
        if !self
            .resolve_operator_state()
            .is_ok_and(|op| op.scope_fingerprint() == ctx.scope_fp)
        {
            return false;
        }
        match ctx.secret_store.get_token() {
            Ok(Some(current)) => current == token,
            Ok(None) => false,
            Err(_) => initial.is_some(),
        }
    }

    fn is_runtime_current(&self, lock: &SessionEpochLock<'_>, rt: &SessionRuntime) -> bool {
        let current = lock.read();
        let current_epoch = current.as_ref().map_or(0, |ep| ep.epoch);
        if !rt.owns_epoch(current_epoch) || current != rt.initial_epoch {
            return false;
        }
        if !self
            .resolve_operator_state()
            .is_ok_and(|op| op.scope_fingerprint() == rt.scope_fp)
        {
            return false;
        }
        match rt.secret_store.get_token() {
            Ok(Some(current_tok)) => current_tok == rt.token,
            Ok(None) => false,
            Err(_) => rt.initial_epoch.is_some(),
        }
    }

    fn prepare_for_epoch(
        &self,
        force_refresh: bool,
        expected: u64,
    ) -> Result<VerifiedConfig, String> {
        let Ok(_op) = self.op_lock.lock() else {
            return Err("Dingo tunnel control lock failed.".to_owned());
        };

        let (initial, ctx, mut persisted, token, valid_cached, effective_min_rev) = {
            let epoch_lock = self.coordination.lock_session_epoch()?;
            let initial = epoch_lock.read();
            let epoch = initial.as_ref().map_or(0, |ep| ep.epoch);
            if expected != 0 && expected != epoch {
                return Err(STALE_SESSION.to_owned());
            }
            let ctx = self.resolve_context()?;
            let persisted = ctx.state_store.load()?;
            let token = ctx
                .secret_store
                .get_token()?
                .ok_or_else(|| "Not signed in. Please open the Dingo app to sign in.".to_owned())?;
            if persisted.account.is_none() {
                return Err("Not signed in. Please open the Dingo app to sign in.".to_owned());
            }
            if initial.as_ref().is_some_and(|ep| {
                !ep.signed_in
                    || ep.scope_fingerprint != ctx.scope_fp
                    || ep.account != persisted.account
            }) {
                return Err(STALE_SESSION.to_owned());
            }
            let now_secs = self.clock.now_secs();
            let cached = ctx.secret_store.get_config().ok().flatten();
            let valid_cached = cached.and_then(|cfg| {
                revalidate_cached_config(
                    &cfg,
                    &ctx.operator.config_key,
                    &persisted.device_id,
                    now_secs,
                    persisted.min_revision,
                )
                .ok()
                .map(|()| cfg)
            });

            let needs_refresh = force_refresh
                || valid_cached.as_ref().is_none_or(|cfg| {
                    cfg.expires_at <= now_secs.saturating_add(EXPIRY_REFRESH_LEAD_SECS)
                });

            if !needs_refresh
                && let Some(cfg) = valid_cached
            {
                return Ok(cfg);
            }

            let effective_min_rev = persisted
                .min_revision
                .max(valid_cached.as_ref().map_or(0, |c| c.revision));
            (initial, ctx, persisted, token, valid_cached, effective_min_rev)
        };

        let result = self.api.get_config(&ctx.operator.api_url, &token);
        match result {
            Ok(raw) => {
                let now_after = self.clock.now_secs();
                let verified = validate_config_response(
                    raw,
                    &ctx.operator.config_key,
                    &persisted.device_id,
                    now_after,
                    effective_min_rev,
                )?;
                // Verify epoch + Keychain token atomically under the coordination lock before
                // persisting so a late fetch from a previous login can never overwrite a new one.
                let epoch_lock = self.coordination.lock_session_epoch()?;
                if !self.is_context_current(&epoch_lock, &initial, &ctx, &token) {
                    return Err(STALE_SESSION.to_owned());
                }
                ctx.secret_store.set_config(&verified)?;
                if let Ok(mut latest) = ctx.state_store.load()
                    && latest.device_id == persisted.device_id
                    && latest.account == persisted.account
                    && verified.revision > latest.min_revision
                {
                    latest.min_revision = verified.revision;
                    let _ = ctx.state_store.save(&latest);
                }
                Ok(verified)
            }
            Err(ApiError::Unauthorized(_)) => {
                let mut epoch_lock = self.coordination.lock_session_epoch()?;
                if !self.is_context_current(&epoch_lock, &initial, &ctx, &token) {
                    return Err(STALE_SESSION.to_owned());
                }
                self.purge_revoked_context_locked(&mut epoch_lock, &ctx, &mut persisted);
                Err("Session expired or was revoked. Please open the Dingo app to sign in again."
                    .to_owned())
            }
            Err(ApiError::Network(net_msg)) => {
                if let Some(cfg) = valid_cached {
                    let now_after = self.clock.now_secs();
                    if revalidate_cached_config(
                        &cfg,
                        &ctx.operator.config_key,
                        &persisted.device_id,
                        now_after,
                        persisted.min_revision,
                    )
                    .is_ok()
                    {
                        if self.coordination.read_session_epoch() != initial {
                            return Err(STALE_SESSION.to_owned());
                        }
                        return Ok(cfg);
                    }
                    if let Ok(epoch_lock) = self.coordination.lock_session_epoch()
                        && self.is_context_current(&epoch_lock, &initial, &ctx, &token)
                    {
                        let _ = ctx.secret_store.delete_config();
                    }
                    return Err(format!(
                        "Cached configuration has expired and server is unreachable: {net_msg}"
                    ));
                }
                if self.coordination.read_session_epoch() != initial {
                    return Err(STALE_SESSION.to_owned());
                }
                Err(net_msg)
            }
            Err(err) => {
                if self.coordination.read_session_epoch() != initial {
                    return Err(STALE_SESSION.to_owned());
                }
                Err(err.user_message())
            }
        }
    }

    fn purge_revoked_context_locked(
        &self,
        epoch_lock: &mut SessionEpochLock<'_>,
        ctx: &ResolvedContext,
        persisted: &mut PersistedState,
    ) {
        let _ = ctx.secret_store.delete_token();
        let _ = ctx.secret_store.delete_config();
        persisted.account = None;
        persisted.reporting = false;
        persisted.diagnostics_auto = false;
        persisted.diagnostics_opt_out = false;
        persisted.min_revision = 0;
        persisted.pending_reports.clear();
        let _ = ctx.state_store.save(persisted);
        let _ = epoch_lock.publish(&ctx.scope_fp, None, false, true, self.clock.now_ms());
    }

    /// Start background tunnel control management for an active session:
    /// acquires App Group `WsLease` BEFORE spawning the `/v1/events` WebSocket worker so the App
    /// never competes with the Extension.
    pub fn start(
        self: &Arc<Self>,
        active_revision: u64,
        active_expires_at_secs: u64,
    ) -> Result<(), String> {
        // Ensure clean state if restarted after a prior stop.
        if self.worker.lock().ok().is_some_and(|w| w.is_some()) {
            return Err("Tunnel control worker is already running.".to_owned());
        }

        // The buffer is per tunnel session: nothing carries over to another account.
        self.runtime_log.clear();
        if let Ok(mut state) = self.logged_state.lock() {
            *state = None;
        }

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let (
            initial_epoch,
            ctx,
            persisted,
            token,
            account,
            cached_config,
            effective_rev,
            effective_exp,
            hourly_tracker,
        ) = {
            let epoch_lock = self.coordination.lock_session_epoch()?;
            let initial_epoch = epoch_lock.read();
            let ctx = self.resolve_context()?;
            let mut persisted = ctx.state_store.load()?;
            let token = ctx
                .secret_store
                .get_token()?
                .ok_or_else(|| "Not signed in. Cannot start tunnel control.".to_owned())?;
            let account = persisted
                .account
                .clone()
                .ok_or_else(|| "Missing signed-in account. Cannot start tunnel control.".to_owned())?;

            if initial_epoch.as_ref().is_some_and(|ep| {
                !ep.signed_in
                    || ep.scope_fingerprint != ctx.scope_fp
                    || ep.account.as_ref() != Some(&account)
            }) {
                return Err(STALE_SESSION.to_owned());
            }

            let cached_config = ctx.secret_store.get_config().ok().flatten().filter(|cfg| {
                revalidate_cached_config(
                    cfg,
                    &ctx.operator.config_key,
                    &persisted.device_id,
                    now_secs,
                    persisted.min_revision,
                )
                .is_ok()
            });

            let effective_rev = if active_revision > 0 {
                active_revision
            } else {
                cached_config.as_ref().map_or(0, |c| c.revision)
            };
            let effective_exp = if active_expires_at_secs > 0 {
                active_expires_at_secs
            } else {
                cached_config.as_ref().map_or(0, |c| c.expires_at)
            };

            // Settings / On-Demand starts can precede the first app launch after upgrade.
            let migrated = persisted.migrate_mobile_diagnostics();
            if effective_rev > persisted.min_revision || migrated {
                persisted.min_revision = persisted.min_revision.max(effective_rev);
                let _ = ctx.state_store.save(&persisted);
            }

            let mut hourly_tracker = HourlyTracker::new();
            if let Ok(saved_hours) = ctx.state_store.load_hours(&account) {
                hourly_tracker.load_from(saved_hours, now_ms);
            }

            (
                initial_epoch,
                ctx,
                persisted,
                token,
                account,
                cached_config,
                effective_rev,
                effective_exp,
                hourly_tracker,
            )
        };

        let session_id = Uuid::new_v4().to_string();

        // Acquire App Group WS lease synchronously BEFORE starting the worker so the App sees it
        // immediately and yields its own `/v1/events` WebSocket without competition.
        self.coordination
            .upsert_extension_ws_lease(&session_id, &ctx.scope_fp, now_ms)?;
        if self.coordination.read_session_epoch() != initial_epoch {
            let _ = self.coordination.release_extension_ws_lease(&session_id);
            return Err(STALE_SESSION.to_owned());
        }

        self.shutdown.store(false, Ordering::Release);
        self.terminated.store(false, Ordering::Release);

        let runtime = SessionRuntime {
            session_id: session_id.clone(),
            operator: ctx.operator,
            scope_fp: ctx.scope_fp,
            token,
            account,
            state_store: ctx.state_store,
            secret_store: ctx.secret_store,
            diagnostics_since_ms: (persisted.diagnostics_auto && !persisted.diagnostics_opt_out)
                .then_some(0),
            persisted,
            cached_config,
            active_revision: effective_rev,
            active_expires_at_secs: effective_exp,
            initial_epoch,
            last_sync_attempt_ms: None,
            last_report_flush_ms: None,
            traffic_tracker: None,
            hourly_tracker,
            active_interval: None,
            has_observed_stats: false,
            diagnostics_task: None,
        };

        if let Ok(mut guard) = self.session.lock() {
            *guard = Some(runtime);
        } else {
            let _ = self.coordination.release_extension_ws_lease(&session_id);
            return Err("Tunnel control session lock poisoned.".to_owned());
        }

        let (signal_tx, signal_rx) = watch::channel(WorkerSignal {
            wake_seq: 0,
            heartbeat_seq: 0,
            shutdown: false,
        });
        let completion = Arc::new(WorkerCompletion::new());

        let engine_arc = Arc::clone(self);
        let completion_clone = Arc::clone(&completion);
        let session_id_clone = session_id.clone();

        let spawn_res = std::thread::Builder::new()
            .name("dingo-tunnel-ctrl".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(rt) = rt {
                    rt.block_on(engine_arc.worker_main(signal_rx, &session_id_clone));
                    rt.shutdown_timeout(Duration::from_millis(150));
                } else {
                    let _ = engine_arc
                        .coordination
                        .release_extension_ws_lease(&session_id_clone);
                }
                completion_clone.mark_done();
            });

        if let Err(e) = spawn_res {
            let _ = self.coordination.release_extension_ws_lease(&session_id);
            if let Ok(mut guard) = self.session.lock() {
                *guard = None;
            }
            return Err(format!("Failed to spawn tunnel control worker: {e}"));
        }

        if let Ok(mut w) = self.worker.lock() {
            *w = Some(RunningWorker {
                session_id,
                signal_tx,
                completion,
            });
        }

        Ok(())
    }

    /// Wake the background worker immediately (on device wake or physical network path change) so
    /// it re-evaluates expiry, session epoch, and reconnects/syncs promptly.
    pub fn notify_wake(&self) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(w) = self.worker.lock()
            && let Some(running) = w.as_ref()
        {
            running.signal_tx.send_modify(|s| {
                s.wake_seq = s.wake_seq.wrapping_add(1);
            });
        }
    }

    /// Perform an explicit synchronous config sync & reload/renewal (invoked from App IPC `sync`).
    pub fn sync_now(&self) -> Result<(u64, u64), String> {
        self.sync_for_epoch(0)
    }

    fn sync_for_epoch(&self, expected: u64) -> Result<(u64, u64), String> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err("Tunnel control is stopping.".to_owned());
        }

        // If the worker is running, run through the live session sync path so reload/renewal,
        // Keychain, anti-rollback, and WS heartbeats stay completely consistent.
        let has_session = self.session.lock().ok().is_some_and(|g| g.is_some());
        if !has_session {
            let cfg = self.prepare_for_epoch(true, expected)?;
            return Ok((cfg.revision, cfg.expires_at));
        }

        match self.perform_session_sync_for_epoch(None, expected) {
            ConfigSyncResult::Applied {
                revision,
                expires_at_secs,
                ..
            } => {
                self.notify_heartbeat();
                Ok((revision, expires_at_secs))
            }
            ConfigSyncResult::Failed { message, .. } => Err(message),
            ConfigSyncResult::Stale => Err(STALE_SESSION.to_owned()),
            ConfigSyncResult::Revoked => {
                Err("Session expired or was revoked. Tunnel disconnected.".to_owned())
            }
            ConfigSyncResult::Shutdown => Err("Tunnel control is stopping.".to_owned()),
        }
    }

    /// Return the shared status contract for one request.
    pub fn status(&self, request_id: ControlRequestId) -> ControlPlaneStatus {
        let stats = self.provider.get_stats().unwrap_or_default();
        let epoch = self.current_session_epoch();
        let stale_worker = self
            .session
            .lock()
            .is_ok_and(|guard| guard.as_ref().is_some_and(|rt| !rt.owns_epoch(epoch)));
        if stale_worker || (stats.session_epoch != 0 && epoch != 0 && stats.session_epoch != epoch)
        {
            return ControlPlaneStatus::error(request_id, epoch, STALE_SESSION);
        }
        // The app sends status after saving a diagnostics toggle. Observe both edges
        // even if the user switches off and back on between two monitor ticks.
        if let Ok(lock) = self.coordination.lock_session_epoch()
            && let Ok(mut guard) = self.session.lock()
            && let Some(rt) = guard.as_mut()
            && rt.initial_epoch == lock.read()
        {
            rt.refresh_preferences(&lock, self.clock.now_ms());
        }
        ControlPlaneStatus {
            request_id,
            session_epoch: if epoch == 0 {
                stats.session_epoch
            } else {
                epoch
            },
            state: stats.state,
            uploaded: stats.uploaded,
            downloaded: stats.downloaded,
            connected_at: (stats.connected_at_ms > 0).then_some(stats.connected_at_ms),
            revision: stats.revision,
            expires_at: None,
            error: None,
            error_kind: None,
        }
    }

    /// Perform a synchronous sync while checking the caller's last observed session epoch.
    pub fn sync_now_with_context(
        &self,
        request_id: ControlRequestId,
        expected_epoch: u64,
    ) -> ControlPlaneStatus {
        let current_epoch = self.current_session_epoch();
        if expected_epoch != 0 && expected_epoch != current_epoch {
            return ControlPlaneStatus::error(request_id, current_epoch, STALE_SESSION);
        }
        match self.sync_for_epoch(current_epoch) {
            Ok((revision, expires_at)) => {
                let mut status = self.status(request_id);
                if status.session_epoch != current_epoch || status.error.is_some() {
                    return ControlPlaneStatus::error(
                        request_id,
                        status.session_epoch,
                        STALE_SESSION,
                    );
                }
                status.revision = revision;
                status.expires_at = Some(expires_at);
                status
            }
            Err(error) => {
                ControlPlaneStatus::error(request_id, self.current_session_epoch(), error)
            }
        }
    }

    fn current_session_epoch(&self) -> u64 {
        self.coordination.read_session_epoch().map_or_else(
            || {
                self.session
                    .lock()
                    .ok()
                    .and_then(|guard| {
                        guard
                            .as_ref()
                            .and_then(|rt| rt.initial_epoch.as_ref().map(|epoch| epoch.epoch))
                    })
                    .unwrap_or(0)
            },
            |epoch| epoch.epoch,
        )
    }

    /// Stop background workers cleanly with bounded teardown (`<= 2.5s`), finalize and best-effort
    /// flush aggregate traffic reports, and release the session-guarded App Group `WsLease`.
    /// Idempotent and safe to call multiple times or concurrently.
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Release);

        let running = self.worker.lock().ok().and_then(|mut w| w.take());
        if let Some(running) = running {
            running.signal_tx.send_modify(|s| {
                s.shutdown = true;
            });
            let finished = running.completion.wait_timeout(self.timing.stop_timeout);
            // Always ensure session-guarded WsLease is released even if shutdown hit timeout.
            let _ = self
                .coordination
                .release_extension_ws_lease(&running.session_id);
            if finished
                && let Ok(mut guard) = self.session.lock()
                && guard
                    .as_ref()
                    .is_some_and(|rt| rt.session_id == running.session_id)
            {
                *guard = None;
            }
        }
    }

    fn notify_heartbeat(&self) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(w) = self.worker.lock()
            && let Some(running) = w.as_ref()
        {
            running.signal_tx.send_modify(|s| {
                s.heartbeat_seq = s.heartbeat_seq.wrapping_add(1);
            });
        }
    }

    fn trigger_terminate_once(&self, reason_code: u32, reason: &str, session_id: &str) {
        {
            let Ok(guard) = self.session.lock() else {
                return;
            };
            if guard.as_ref().is_none_or(|rt| rt.session_id != session_id) {
                return;
            }
            self.shutdown.store(true, Ordering::Release);
        }
        let _ = self.coordination.release_extension_ws_lease(session_id);
        if !self.terminated.swap(true, Ordering::AcqRel) {
            self.provider.terminate_tunnel(reason_code, reason);
        }
    }

    fn session_ws_target(&self, session_id: &str) -> Option<(String, String)> {
        let guard = self.session.lock().ok()?;
        let rt = guard.as_ref().filter(|rt| rt.session_id == session_id)?;
        Some((rt.operator.api_url.clone(), rt.token.clone()))
    }

    fn refresh_lease(&self, session_id: &str) -> bool {
        // Transient file errors (e.g. a locked device) are retried on the next tick.
        // Only an observed change of ownership ends this worker.
        self.coordination
            .refresh_extension_ws_lease(session_id, self.clock.now_ms())
            .unwrap_or(true)
    }

    fn build_heartbeat_event(
        &self,
        session_id: &str,
        device_info: Option<dingo_core::types::DeviceInfo>,
    ) -> Option<ClientEvent> {
        let stats = self.provider.get_stats();
        let epoch = self.current_session_epoch();
        let active_rev = {
            let guard = self.session.lock().ok()?;
            let rt = guard.as_ref()?;
            if rt.session_id != session_id
                || !rt.owns_epoch(epoch)
                || stats.is_some_and(|s| s.session_epoch != 0 && !rt.owns_epoch(s.session_epoch))
            {
                return None;
            }
            rt.active_revision
        };
        let (state, uploaded, downloaded, revision, active_tcp) = match stats {
            Some(s) => (
                s.state,
                s.uploaded,
                s.downloaded,
                if s.revision > 0 { s.revision } else { active_rev },
                if s.state == TunnelState::Connected {
                    s.active_tcp
                } else {
                    0
                },
            ),
            None => (TunnelState::Connected, 0, 0, active_rev, 0),
        };
        Some(ClientEvent::Heartbeat {
            capabilities: if self.provider.supports_probe() {
                PROBE_CAPABILITIES
            } else {
                &[]
            },
            revision,
            state,
            uploaded,
            downloaded,
            active_tcp,
            device_info,
            logs: true,
        })
    }

    fn snapshot_access(&self, session_id: &str, live: bool) -> Option<(u64, u64)> {
        let lock = self.coordination.lock_session_epoch().ok()?;
        let mut guard = self.session.lock().ok()?;
        let rt = guard.as_mut()?;
        let now = self.clock.now_ms();
        let lease = self.coordination.read_ws_lease()?;
        if self.shutdown.load(Ordering::Acquire)
            || rt.session_id != session_id
            || lease.session_id != session_id
            || lease.scope_fingerprint != rt.scope_fp
            || !lease.is_active_at(now, WS_LEASE_TTL_MS)
            || rt.active_expires_at_secs <= now / 1000
            || !self.is_runtime_current(&lock, rt)
            || !rt.refresh_preferences(&lock, now)
        {
            return None;
        }
        // A server watch is independent of the completed-sample preference.
        let since = if live { 0 } else { rt.diagnostics_since_ms? };
        Some((rt.initial_epoch.as_ref().map_or(0, |ep| ep.epoch), since))
    }

    fn live_snapshot(&self, session_id: &str) -> Option<String> {
        let (epoch, _) = self.snapshot_access(session_id, true)?;
        let snapshot = self.provider.control_snapshot(epoch, true)?;
        let (_, json) = build_connections_event(snapshot.flows, snapshot.partial);
        self.snapshot_access(session_id, true)?;
        Some(json)
    }

    /// The epoch to probe under, when this session is still current and its engine runs
    /// `revision`.
    fn probe_target(&self, session_id: &str, revision: u64) -> Result<u64, &'static str> {
        let (epoch, _) = self.snapshot_access(session_id, true).ok_or("failed")?;
        let stats = self.provider.get_stats().ok_or("inactive")?;
        if stats.state != TunnelState::Connected {
            return Err("inactive");
        }
        let active = if stats.revision > 0 {
            stats.revision
        } else {
            let guard = self.session.lock().map_err(|_| "failed")?;
            guard.as_ref().map_or(0, |rt| rt.active_revision)
        };
        (active == revision).then_some(epoch).ok_or("revision")
    }

    fn run_probe(
        &self,
        session_id: &str,
        request: &ProbeRequest,
    ) -> Result<Vec<ProbeRow>, &'static str> {
        if !self.provider.supports_probe() {
            return Err("unsupported");
        }
        if self.probe_running.swap(true, Ordering::AcqRel) {
            return Err("busy");
        }
        let _slot = ProbeSlot(&self.probe_running);
        let epoch = self.probe_target(session_id, request.revision)?;
        let rows = self.provider.probe(epoch, request)?;
        // A result never crosses a logout, account switch or configuration change.
        if self.probe_target(session_id, request.revision)? != epoch {
            return Err("failed");
        }
        Ok(rows)
    }

    /// Read the health the engine already recorded, at most once a minute, and warn about
    /// nodes and groups that are down. Sends no traffic and stays off the probe slot.
    fn log_node_health(&self, session_id: &str) {
        if !self.provider.supports_probe() || self.probe_running.load(Ordering::Acquire) {
            return;
        }
        // First, so a heartbeat with no read due costs no engine call.
        let Some(read) = self.runtime_log.health_due(0, self.clock.now_ms()) else {
            return;
        };
        let Some(revision) = self.provider.get_stats().map(|stats| {
            if stats.revision > 0 {
                stats.revision
            } else {
                self.session.lock().ok().map_or(0, |guard| {
                    guard.as_ref().map_or(0, |rt| rt.active_revision)
                })
            }
        }) else {
            return;
        };
        let Ok(epoch) = self.probe_target(session_id, revision) else {
            return;
        };
        let request = ProbeRequest {
            id: "health-log".to_owned(),
            revision,
            kind: ProbeKind::Health,
            node: None,
        };
        let Ok(rows) = self.provider.probe(epoch, &request) else {
            return;
        };
        // A restart from here on clears the log, which voids `read`.
        if self.probe_target(session_id, revision) == Ok(epoch) {
            self.runtime_log
                .record_health(read, revision, self.clock.now_ms(), rows);
        }
    }

    // One in-flight POST per session. The engine retains its own bounded, deduplicated
    // closed ring. Never queue samples on disk or delay WS lease renewal on network I/O.
    fn schedule_diagnostics(self: &Arc<Self>, session_id: &str) {
        let Ok(mut guard) = self.session.lock() else {
            return;
        };
        let Some(rt) = guard.as_mut().filter(|rt| rt.session_id == session_id) else {
            return;
        };
        if rt.diagnostics_since_ms.is_none()
            || rt.diagnostics_task.as_ref().is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let engine = Arc::clone(self);
        let sid = session_id.to_owned();
        rt.diagnostics_task = Some(tokio::task::spawn_blocking(move || {
            engine.upload_diagnostics(&sid);
        }));
    }

    fn upload_diagnostics(&self, session_id: &str) {
        let Some((epoch, since)) = self.snapshot_access(session_id, false) else {
            return;
        };
        let Some(mut snapshot) = self.provider.control_snapshot(epoch, false) else {
            return;
        };
        snapshot.connections.retain(|row| row.started_at > since);
        for batch in build_diagnostic_batches(&snapshot.connections) {
            let Some((url, token)) = self.session_ws_target(session_id) else {
                return;
            };
            if self.snapshot_access(session_id, false) != Some((epoch, since)) {
                return;
            }
            if matches!(
                self.api.post_diagnostics(&url, &token, &batch),
                Err(ApiError::Unauthorized(_))
            ) {
                if !self.shutdown.load(Ordering::Acquire) {
                    self.handle_revocation(session_id);
                }
                return;
            }
        }
    }

    /// Check cross-process logout / server switch / revocation, capture aggregate byte deltas into
    /// local 35-day `HourlyTracker` and opt-in `TrafficReport` queue, flush due reports, and check
    /// config renewal / expiry. Returns `true` if the worker should keep running, `false` if the
    /// session terminated or shut down.
    fn log_event(&self, event: LogEvent) {
        self.runtime_log.record(0, self.clock.now_ms(), event);
    }

    fn log_engine_state(&self) {
        let Some(stats) = self.provider.get_stats() else {
            return;
        };
        if let Ok(mut last) = self.logged_state.lock()
            && last.replace(stats.state) != Some(stats.state)
        {
            self.log_event(LogEvent::TunnelState(stats.state));
        }
    }

    /// Returns `false` when the socket failed; the unsent batch is kept for the next connection.
    async fn flush_runtime_logs(
        &self,
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> bool {
        let entries = self.runtime_log.take_batch(0);
        if entries.is_empty() {
            return true;
        }
        let event = ClientEvent::Logs { entries };
        let Ok(json) = serde_json::to_string(&event) else {
            return true;
        };
        let sent = send_ws_text(ws, json, self.timing.realtime.connect_timeout).await;
        if !sent && let ClientEvent::Logs { entries } = event {
            self.runtime_log.restore(0, entries);
        }
        sent
    }

    fn run_monitor_tick(self: &Arc<Self>, session_id: &str) -> bool {
        if self.shutdown.load(Ordering::Acquire) {
            return false;
        }

        self.log_engine_state();

        // 1. Verify cross-process session integrity (logout, server switch, revocation, token removal).
        if let Some((code, msg)) = self.check_external_session_invalidation() {
            self.trigger_terminate_once(code, &msg, session_id);
            return false;
        }

        self.refresh_resource_source(session_id);

        // 2. Capture aggregate stats into 35-day local HourlyTracker and opt-in report intervals.
        let (should_sync, should_flush, expired_unrenewed) =
            self.observe_stats_and_schedule(session_id);

        // 3. Flush queued opt-in aggregate traffic reports (`POST /v1/reports`).
        if should_flush {
            self.flush_pending_reports(false, session_id);
            if self.shutdown.load(Ordering::Acquire) {
                return false;
            }
        }

        // 4. Sync/renew config when due or nearing expiry.
        if should_sync || expired_unrenewed {
            match self.perform_session_sync(None) {
                ConfigSyncResult::Applied { .. } => {
                    self.notify_heartbeat();
                }
                ConfigSyncResult::Revoked
                | ConfigSyncResult::Stale
                | ConfigSyncResult::Shutdown => {
                    return false;
                }
                ConfigSyncResult::Failed { .. } => {}
            }
        }

        // 5. Hard expiry enforcement: if still expired after renewal attempt, terminate immediately.
        if self.is_active_config_expired() {
            self.log_event(LogEvent::TunnelConfigExpired);
            self.purge_expired_config(session_id);
            self.trigger_terminate_once(
                REASON_EXPIRED,
                "Configuration expired and could not be renewed. Tunnel disconnected.",
                session_id,
            );
            return false;
        }

        self.schedule_diagnostics(session_id);
        !self.shutdown.load(Ordering::Acquire)
    }

    fn check_external_session_invalidation(&self) -> Option<(u32, String)> {
        let (scope_fp, account, token, secret_store, initial_epoch_num) = {
            let guard = self.session.lock().ok()?;
            let rt = guard.as_ref()?;
            (
                rt.scope_fp.clone(),
                rt.account.clone(),
                rt.token.clone(),
                Arc::clone(&rt.secret_store),
                rt.initial_epoch.as_ref().map_or(0, |e| e.epoch),
            )
        };

        // A. Server switch check via App Group operator override + embedded default.
        match self.resolve_operator_state() {
            Ok(op) if op.scope_fingerprint() == scope_fp => {}
            _ => {
                return Some((
                    REASON_LOGGED_OUT_OR_SWITCHED,
                    "Server configuration changed. Tunnel disconnected.".to_owned(),
                ));
            }
        }

        // B. Cross-process SessionEpoch check (App logout / account switch / revocation).
        if let Some(ep) = self.coordination.read_session_epoch() {
            if ep.scope_fingerprint != scope_fp {
                return Some((
                    REASON_LOGGED_OUT_OR_SWITCHED,
                    "Server configuration changed. Tunnel disconnected.".to_owned(),
                ));
            }
            if !ep.signed_in {
                if ep.revoked {
                    return Some((
                        REASON_REVOKED,
                        "Session expired or was revoked. Tunnel disconnected; please sign in again."
                            .to_owned(),
                    ));
                }
                return Some((
                    REASON_LOGGED_OUT_OR_SWITCHED,
                    "Signed out in the Dingo app. Tunnel disconnected.".to_owned(),
                ));
            }
            if ep.epoch != initial_epoch_num || ep.account.as_deref() != Some(account.as_str()) {
                return Some((
                    REASON_LOGGED_OUT_OR_SWITCHED,
                    "Session changed in the Dingo app. Tunnel disconnected.".to_owned(),
                ));
            }
        }

        // C. Shared Keychain token presence & match check (handles races where Keychain was wiped
        //    directly; transient Keychain errors are ignored so locked-device states don't drop VPN).
        if let Ok(kc_token) = secret_store.get_token() {
            match kc_token {
                None => {
                    return Some((
                        REASON_LOGGED_OUT_OR_SWITCHED,
                        "Signed out in the Dingo app. Tunnel disconnected.".to_owned(),
                    ));
                }
                Some(current_tok) if current_tok != token => {
                    return Some((
                        REASON_LOGGED_OUT_OR_SWITCHED,
                        "Session changed in the Dingo app. Tunnel disconnected.".to_owned(),
                    ));
                }
                Some(_) => {}
            }
        }

        None
    }

    fn observe_stats_and_schedule(&self, session_id: &str) -> (bool, bool, bool) {
        let stats = self.provider.get_stats();
        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let Ok(epoch_lock) = self.coordination.lock_session_epoch() else {
            return (false, false, false);
        };
        let Ok(mut guard) = self.session.lock() else {
            return (false, false, false);
        };
        let Some(rt) = guard.as_mut() else {
            return (false, false, false);
        };

        if rt.session_id != session_id
            || !self.is_runtime_current(&epoch_lock, rt)
            || stats.is_some_and(|s| s.session_epoch != 0 && !rt.owns_epoch(s.session_epoch))
        {
            return (false, false, false);
        }

        // A temporary state file read failure must not interrupt expiry renewal.
        let preferences_loaded = rt.refresh_preferences(&epoch_lock, now_ms);
        if let Some(s) = stats.filter(|_| preferences_loaded) {
            if s.revision > 0 && s.revision > rt.active_revision {
                rt.active_revision = s.revision;
            }
            let baseline_only = !rt.has_observed_stats;
            rt.has_observed_stats = true;

            match s.state {
                TunnelState::Connected | TunnelState::Disconnecting => {
                    let conn_at = if s.connected_at_ms > 0 {
                        s.connected_at_ms
                    } else {
                        now_ms
                    };
                    let (delta_up, delta_down) = TrafficDeltaTracker::observe(
                        &mut rt.traffic_tracker,
                        conn_at,
                        s.uploaded,
                        s.downloaded,
                        baseline_only,
                    );
                    if rt.hourly_tracker.add_delta(now_ms, delta_up, delta_down) {
                        let hours = rt.hourly_tracker.snapshot(now_ms);
                        let _ = rt.state_store.save_hours(&rt.account, &hours);
                    }

                    if rt.persisted.reporting && s.state == TunnelState::Connected {
                        let rev = if s.revision > 0 {
                            s.revision
                        } else {
                            rt.active_revision
                        };
                        let reset = rt.active_interval.as_ref().is_none_or(|iv| {
                            iv.connected_at_ms != conn_at
                                || s.uploaded < iv.observed_uploaded
                                || s.downloaded < iv.observed_downloaded
                        });
                        if reset {
                            Self::finalize_interval_locked(rt, now_ms);
                            let (base_up, base_down, iv_start) = if !baseline_only {
                                (0, 0, conn_at.min(now_ms))
                            } else {
                                (s.uploaded, s.downloaded, now_ms)
                            };
                            rt.active_interval = Some(ActiveReportInterval {
                                connected_at_ms: conn_at,
                                interval_started_at_ms: iv_start,
                                reported_uploaded: base_up,
                                reported_downloaded: base_down,
                                observed_uploaded: s.uploaded,
                                observed_downloaded: s.downloaded,
                                revision: rev,
                            });
                        }

                        if let Some(iv) = rt.active_interval.as_mut() {
                            if rev > 0 {
                                iv.revision = rev;
                            }
                            iv.observed_uploaded = s.uploaded;
                            iv.observed_downloaded = s.downloaded;
                            let d_up = iv.observed_uploaded.saturating_sub(iv.reported_uploaded);
                            let d_down = iv
                                .observed_downloaded
                                .saturating_sub(iv.reported_downloaded);
                            let elapsed = now_ms.saturating_sub(iv.interval_started_at_ms);
                            let report_ms = self.timing.report_interval.as_millis() as u64;
                            if elapsed >= report_ms && (d_up > 0 || d_down > 0) {
                                let report = TrafficReport {
                                    id: Uuid::new_v4().to_string(),
                                    revision: iv.revision,
                                    started_at: iv.interval_started_at_ms,
                                    ended_at: now_ms.max(iv.interval_started_at_ms),
                                    uploaded: d_up,
                                    downloaded: d_down,
                                };
                                iv.interval_started_at_ms = now_ms;
                                iv.reported_uploaded = iv.observed_uploaded;
                                iv.reported_downloaded = iv.observed_downloaded;
                                Self::enqueue_report(&mut rt.persisted, report);
                                let _ = rt.state_store.save(&rt.persisted);
                            }
                        }
                    }
                }
                TunnelState::Disconnected | TunnelState::Error => {
                    rt.traffic_tracker = None;
                    Self::finalize_interval_locked(rt, now_ms);
                }
                TunnelState::Connecting => {}
            }
        }

        let expired = rt.active_expires_at_secs > 0 && now_secs >= rt.active_expires_at_secs;
        let nearing_expiry = rt.active_expires_at_secs > 0
            && rt.active_expires_at_secs <= now_secs.saturating_add(EXPIRY_REFRESH_LEAD_SECS);
        let sync_interval_ms = self.timing.sync_interval.as_millis() as u64;
        let sync_retry_ms = self.timing.sync_retry_backoff.as_millis() as u64;
        let sync_due = match rt.last_sync_attempt_ms {
            None => nearing_expiry || expired,
            Some(last) => {
                let elapsed = now_ms.saturating_sub(last);
                if expired || nearing_expiry {
                    elapsed >= sync_retry_ms
                } else {
                    elapsed >= sync_interval_ms
                }
            }
        };

        let flush_retry_ms = self.timing.report_flush_retry.as_millis() as u64;
        let flush_due = preferences_loaded
            && rt.persisted.reporting
            && !rt.persisted.pending_reports.is_empty()
            && rt
                .last_report_flush_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= flush_retry_ms);

        (sync_due, flush_due, expired)
    }

    fn finalize_interval_locked(rt: &mut SessionRuntime, now_ms: u64) {
        let Some(iv) = rt.active_interval.take() else {
            return;
        };
        if !rt.persisted.reporting {
            return;
        }
        let d_up = iv.observed_uploaded.saturating_sub(iv.reported_uploaded);
        let d_down = iv
            .observed_downloaded
            .saturating_sub(iv.reported_downloaded);
        if d_up == 0 && d_down == 0 {
            return;
        }
        let report = TrafficReport {
            id: Uuid::new_v4().to_string(),
            revision: iv.revision,
            started_at: iv.interval_started_at_ms,
            ended_at: now_ms.max(iv.interval_started_at_ms),
            uploaded: d_up,
            downloaded: d_down,
        };
        Self::enqueue_report(&mut rt.persisted, report);
        let _ = rt.state_store.save(&rt.persisted);
    }

    fn enqueue_report(persisted: &mut PersistedState, report: TrafficReport) {
        persisted.pending_reports.push(report);
        if persisted.pending_reports.len() > MAX_PENDING_REPORTS {
            let excess = persisted.pending_reports.len() - MAX_PENDING_REPORTS;
            persisted.pending_reports.drain(0..excess);
        }
    }

    fn finalize_and_flush_on_shutdown(&self, session_id: &str) {
        let now_ms = self.clock.now_ms();
        let stats = self.provider.get_stats();
        if self
            .coordination
            .read_ws_lease()
            .is_some_and(|lease| lease.session_id != session_id)
        {
            return;
        }
        if let Ok(epoch_lock) = self.coordination.lock_session_epoch()
            && let Ok(mut guard) = self.session.lock()
            && let Some(rt) = guard.as_mut()
            && rt.session_id == session_id
            && self.is_runtime_current(&epoch_lock, rt)
            && rt.refresh_preferences(&epoch_lock, now_ms)
        {
            if let Some(s) = stats
                && (s.session_epoch == 0 || rt.owns_epoch(s.session_epoch))
                && matches!(s.state, TunnelState::Connected | TunnelState::Disconnecting)
            {
                let conn_at = if s.connected_at_ms > 0 {
                    s.connected_at_ms
                } else {
                    now_ms
                };
                let (d_up, d_down) = TrafficDeltaTracker::observe(
                    &mut rt.traffic_tracker,
                    conn_at,
                    s.uploaded,
                    s.downloaded,
                    !rt.has_observed_stats,
                );
                if rt.hourly_tracker.add_delta(now_ms, d_up, d_down) {
                    let hours = rt.hourly_tracker.snapshot(now_ms);
                    let _ = rt.state_store.save_hours(&rt.account, &hours);
                }
                if let Some(iv) = rt.active_interval.as_mut() {
                    if s.uploaded >= iv.observed_uploaded {
                        iv.observed_uploaded = s.uploaded;
                    }
                    if s.downloaded >= iv.observed_downloaded {
                        iv.observed_downloaded = s.downloaded;
                    }
                }
            }
            Self::finalize_interval_locked(rt, now_ms);
        }
        self.flush_pending_reports(true, session_id);
    }

    fn flush_pending_reports(&self, is_shutdown: bool, session_id: &str) {
        let epoch = self.current_session_epoch();
        let (api_url, token, reports) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            let Some(rt) = guard.as_mut() else {
                return;
            };
            if rt.session_id != session_id
                || !rt.owns_epoch(epoch)
                || !rt.persisted.reporting
                || rt.persisted.pending_reports.is_empty()
            {
                return;
            }
            rt.last_report_flush_ms = Some(self.clock.now_ms());
            (
                rt.operator.api_url.clone(),
                rt.token.clone(),
                rt.persisted.pending_reports.clone(),
            )
        };

        let client: &dyn ControlApi = if is_shutdown {
            self.shutdown_api.as_ref()
        } else {
            self.api.as_ref()
        };

        let deadline = if is_shutdown {
            Some(Instant::now() + self.timing.shutdown_flush_timeout)
        } else {
            None
        };

        let mut sent_ids: Vec<String> = Vec::new();
        let mut revoked = false;

        for report in &reports {
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                break;
            }
            match client.post_report(&api_url, &token, report) {
                Ok(()) => sent_ids.push(report.id.clone()),
                Err(ApiError::Unauthorized(_)) => {
                    revoked = true;
                    break;
                }
                Err(ApiError::HttpStatus { status, .. })
                    if (400..500).contains(&status) && status != 429 =>
                {
                    sent_ids.push(report.id.clone());
                }
                Err(_) => break,
            }
        }

        if revoked {
            let _ = self.handle_revocation(session_id);
            return;
        }

        if !sent_ids.is_empty()
            && let Ok(epoch_lock) = self.coordination.lock_session_epoch()
            && epoch_lock.current_epoch() == epoch
            && let Ok(mut guard) = self.session.lock()
            && let Some(rt) = guard.as_mut()
            && rt.session_id == session_id
            && self.is_runtime_current(&epoch_lock, rt)
            && rt.refresh_preferences(&epoch_lock, self.clock.now_ms())
        {
            rt.persisted
                .pending_reports
                .retain(|r| !sent_ids.contains(&r.id));
            if rt.persisted.pending_reports.is_empty() {
                rt.last_report_flush_ms = None;
            }
            let _ = rt.state_store.save(&rt.persisted);
        }
    }

    fn is_active_config_expired(&self) -> bool {
        let now_secs = self.clock.now_secs();
        self.session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|rt| rt.active_expires_at_secs))
            .is_some_and(|exp| exp > 0 && now_secs >= exp)
    }

    fn purge_expired_config(&self, session_id: &str) {
        if let Ok(epoch_lock) = self.coordination.lock_session_epoch()
            && let Ok(mut guard) = self.session.lock()
            && let Some(rt) = guard.as_mut()
            && rt.session_id == session_id
            && self.is_runtime_current(&epoch_lock, rt)
        {
            rt.cached_config = None;
            let _ = rt.secret_store.delete_config();
        }
    }

    fn handle_revocation(&self, session_id: &str) -> bool {
        // A delayed WS close, 401, or report rejection can arrive after a new login, logout, or
        // server switch. Serialize the epoch check, Keychain wipe, and revoked epoch publication
        // under the shared coordination lock so a late revocation can never touch a newer session.
        let mut revoked_current = false;
        let mut superseded_active_session = false;
        if let Ok(mut epoch_lock) = self.coordination.lock_session_epoch()
            && let Ok(mut guard) = self.session.lock()
            && let Some(rt) = guard.as_mut()
            && rt.session_id == session_id
        {
            if self.is_runtime_current(&epoch_lock, rt) {
                let _ = rt.secret_store.delete_token();
                let _ = rt.secret_store.delete_config();
                rt.cached_config = None;
                rt.active_interval = None;
                rt.traffic_tracker = None;
                rt.persisted.account = None;
                rt.persisted.reporting = false;
                rt.persisted.diagnostics_auto = false;
                rt.persisted.diagnostics_opt_out = false;
                rt.persisted.min_revision = 0;
                rt.persisted.pending_reports.clear();
                let _ = rt.state_store.save(&rt.persisted);
                let _ = epoch_lock.publish(
                    &rt.scope_fp,
                    None,
                    false,
                    true,
                    self.clock.now_ms(),
                );
                revoked_current = true;
            } else {
                superseded_active_session = true;
            }
        }
        if revoked_current {
            self.trigger_terminate_once(
                REASON_REVOKED,
                "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                session_id,
            );
        } else if superseded_active_session {
            self.terminate_superseded_session(session_id);
        }
        revoked_current
    }

    fn terminate_superseded_session(&self, session_id: &str) {
        self.trigger_terminate_once(
            REASON_LOGGED_OUT_OR_SWITCHED,
            "Session changed in the Dingo app. Tunnel disconnected.",
            session_id,
        );
    }

    fn scope_still_active(&self, scope_fp: &str) -> bool {
        self.resolve_operator_state()
            .is_ok_and(|op| op.scope_fingerprint() == scope_fp)
    }

    fn perform_session_sync(&self, pushed_revision: Option<u64>) -> ConfigSyncResult {
        self.perform_session_sync_for_epoch(pushed_revision, 0)
    }

    fn log_sync_result(&self, result: &ConfigSyncResult) {
        match result {
            ConfigSyncResult::Applied { .. } => self.log_event(LogEvent::ConfigApplied),
            ConfigSyncResult::Failed { failure, .. } => {
                self.log_event(LogEvent::ConfigFailed(*failure));
            }
            ConfigSyncResult::Revoked
            | ConfigSyncResult::Stale
            | ConfigSyncResult::Shutdown => {}
        }
    }

    fn perform_session_sync_for_epoch(
        &self,
        pushed_revision: Option<u64>,
        expected: u64,
    ) -> ConfigSyncResult {
        let result = self.sync_session_config(pushed_revision, expected);
        self.log_sync_result(&result);
        result
    }

    fn sync_session_config(
        &self,
        pushed_revision: Option<u64>,
        expected: u64,
    ) -> ConfigSyncResult {
        if self.shutdown.load(Ordering::Acquire) {
            return ConfigSyncResult::Shutdown;
        }
        let Ok(_op) = self.op_lock.lock() else {
            return ConfigSyncResult::Failed {
                revision: pushed_revision.unwrap_or(0),
                failure: ConfigFailure::classify(ConfigStage::Fetch, "Tunnel control lock failed."),
                message: "Tunnel control lock failed.".to_owned(),
            };
        };
        if self.shutdown.load(Ordering::Acquire) {
            return ConfigSyncResult::Shutdown;
        }

        let epoch = self.current_session_epoch();
        if expected != 0 && expected != epoch {
            return ConfigSyncResult::Stale;
        }
        let (
            session_id,
            operator,
            scope_fp,
            token,
            device_id,
            effective_min_rev,
            prev_cached,
            active_rev,
            active_exp,
        ) = {
            let Ok(mut guard) = self.session.lock() else {
                return ConfigSyncResult::Failed {
                    revision: pushed_revision.unwrap_or(0),
                    failure: ConfigFailure::classify(
                        ConfigStage::Fetch,
                        "Tunnel control session lock failed.",
                    ),
                    message: "Tunnel control session lock failed.".to_owned(),
                };
            };
            let Some(rt) = guard.as_mut() else {
                return ConfigSyncResult::Shutdown;
            };
            if !rt.owns_epoch(epoch) {
                let sid = rt.session_id.clone();
                drop(guard);
                self.terminate_superseded_session(&sid);
                return ConfigSyncResult::Stale;
            }
            rt.last_sync_attempt_ms = Some(self.clock.now_ms());
            let min_rev = rt
                .persisted
                .min_revision
                .max(rt.cached_config.as_ref().map_or(0, |c| c.revision))
                .max(rt.active_revision);
            (
                rt.session_id.clone(),
                rt.operator.clone(),
                rt.scope_fp.clone(),
                rt.token.clone(),
                rt.persisted.device_id.clone(),
                min_rev,
                rt.cached_config.clone(),
                rt.active_revision,
                rt.active_expires_at_secs,
            )
        };

        let result = self.api.get_config(&operator.api_url, &token);
        if self.shutdown.load(Ordering::Acquire) {
            return ConfigSyncResult::Shutdown;
        }
        if self.current_session_epoch() != epoch || !self.scope_still_active(&scope_fp) {
            self.terminate_superseded_session(&session_id);
            return ConfigSyncResult::Stale;
        }
        let raw_config = match result {
            Ok(cfg) => cfg,
            Err(ApiError::Unauthorized(_)) => {
                if self.handle_revocation(&session_id) {
                    return ConfigSyncResult::Revoked;
                }
                return ConfigSyncResult::Stale;
            }
            Err(err) => {
                return ConfigSyncResult::Failed {
                    revision: pushed_revision.unwrap_or(0),
                    failure: ConfigFailure::fetch(&err),
                    message: err.user_message(),
                };
            }
        };

        if self.shutdown.load(Ordering::Acquire) {
            return ConfigSyncResult::Shutdown;
        }

        let attempted_rev = if raw_config.revision > 0 {
            raw_config.revision
        } else {
            pushed_revision.unwrap_or(0)
        };

        let now_secs = self.clock.now_secs();
        let verified = match validate_config_response(
            raw_config,
            &operator.config_key,
            &device_id,
            now_secs,
            effective_min_rev,
        ) {
            Ok(v) => v,
            Err(reason) => {
                return ConfigSyncResult::Failed {
                    revision: attempted_rev,
                    failure: ConfigFailure::classify(ConfigStage::Verify, &reason),
                    message: reason,
                };
            }
        };

        if let Some(target) = pushed_revision
            && target > 0
            && verified.revision < target
        {
            return ConfigSyncResult::Failed {
                revision: target,
                failure: ConfigFailure {
                    resource: ConfigResource::Config,
                    stage: ConfigStage::Verify,
                    reason: ConfigReason::Outdated,
                },
                message: format!(
                    "Server returned revision {} older than pushed revision {target}.",
                    verified.revision
                ),
            };
        }

        let prev_rev = prev_cached.as_ref().map_or(active_rev, |c| c.revision);
        let prev_exp = prev_cached
            .as_ref()
            .map_or(active_exp, |c| c.expires_at.max(active_exp));
        let yaml_changed = prev_cached
            .as_ref()
            .is_some_and(|old| old.yaml != verified.yaml);
        let rev_changed = verified.revision != active_rev || verified.revision != prev_rev;
        let need_reload = rev_changed || yaml_changed;

        if self.current_session_epoch() != epoch || !self.scope_still_active(&scope_fp) {
            self.terminate_superseded_session(&session_id);
            return ConfigSyncResult::Stale;
        }
        if need_reload {
            if self.shutdown.load(Ordering::Acquire) {
                return ConfigSyncResult::Shutdown;
            }
            if let Err(err) =
                self.provider
                    .reload_config(&verified.yaml, verified.revision, verified.expires_at)
            {
                return ConfigSyncResult::Failed {
                    revision: verified.revision,
                    failure: ConfigFailure::classify(ConfigStage::Apply, &err),
                    message: err,
                };
            }
        } else if verified.expires_at > prev_exp {
            let _ = self
                .provider
                .renew_expiry(verified.revision, verified.expires_at);
        }

        let stale_commit = {
            let Ok(epoch_lock) = self.coordination.lock_session_epoch() else {
                return ConfigSyncResult::Failed {
                    revision: verified.revision,
                    failure: ConfigFailure::classify(
                        ConfigStage::Store,
                        "Session epoch lock failed.",
                    ),
                    message: "Session epoch lock failed.".to_owned(),
                };
            };
            if epoch_lock.current_epoch() != epoch {
                true
            } else {
                let Ok(mut guard) = self.session.lock() else {
                    return ConfigSyncResult::Shutdown;
                };
                if let Some(rt) = guard
                    .as_mut()
                    .filter(|rt| rt.session_id == session_id && self.is_runtime_current(&epoch_lock, rt))
                {
                    let _ = rt.secret_store.set_config(&verified);
                    rt.persisted.min_revision = rt.persisted.min_revision.max(verified.revision);
                    rt.cached_config = Some(verified.clone());
                    rt.active_revision = verified.revision;
                    rt.active_expires_at_secs = verified.expires_at;
                    if rt.refresh_preferences(&epoch_lock, self.clock.now_ms()) {
                        let _ = rt.state_store.save(&rt.persisted);
                    }
                    false
                } else {
                    true
                }
            }
        };
        if stale_commit {
            self.terminate_superseded_session(&session_id);
            return ConfigSyncResult::Stale;
        }

        ConfigSyncResult::Applied {
            revision: verified.revision,
            expires_at_secs: verified.expires_at,
            changed: need_reload || verified.expires_at > prev_exp,
        }
    }

    async fn worker_main(
        self: Arc<Self>,
        mut signal_rx: watch::Receiver<WorkerSignal>,
        session_id: &str,
    ) {
        let tls_config = match self.timing.realtime.tls_config_override.clone() {
            Some(custom) => Some(custom),
            None => build_platform_tls_config().ok(),
        };

        let mut lease_interval = tokio::time::interval_at(
            (Instant::now() + self.timing.lease_heartbeat_interval).into(),
            self.timing.lease_heartbeat_interval,
        );
        lease_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut monitor_interval = tokio::time::interval_at(
            (Instant::now() + self.timing.monitor_interval).into(),
            self.timing.monitor_interval,
        );
        monitor_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut backoff_attempt: u32 = 0;
        let mut connected_once = false;

        'outer: loop {
            if self.shutdown.load(Ordering::Acquire) {
                break 'outer;
            }

            let Some((api_url, token)) = self.session_ws_target(session_id) else {
                break 'outer;
            };
            if !self.refresh_lease(session_id) {
                break 'outer;
            }

            let Ok(ws_url) = build_events_ws_url(&api_url) else {
                // Invalid WS URL: keep monitor + lease loop running until stop.
                self.run_offline_monitor_loop(
                    &mut signal_rx,
                    &mut lease_interval,
                    &mut monitor_interval,
                    session_id,
                )
                .await;
                break 'outer;
            };

            let connect_fut = connect_events_ws_with_timeout(
                &ws_url,
                &token,
                tls_config.clone(),
                self.timing.realtime.connect_timeout,
            );
            tokio::pin!(connect_fut);

            let connect_outcome = loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal(&mut signal_rx, &self.shutdown) => {
                        break 'outer;
                    }
                    _ = lease_interval.tick() => {
                        if !self.refresh_lease(session_id) {
                            break 'outer;
                        }
                    }
                    _ = monitor_interval.tick() => {
                        let eng = Arc::clone(&self);
                        let sid = session_id.to_owned();
                        let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                            .await
                            .unwrap_or(false);
                        if !keep_going {
                            break 'outer;
                        }
                    }
                    outcome = &mut connect_fut => break outcome,
                }
            };

            match connect_outcome {
                WsConnectOutcome::Connected(mut ws) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        close_ws_best_effort(&mut ws).await;
                        break 'outer;
                    }
                    self.log_event(LogEvent::ControlConnected);
                    let is_reconnect = connected_once;
                    connected_once = true;
                    let connected_at = Instant::now();

                    let keep_running = self
                        .run_connected_ws(
                            &mut ws,
                            &mut signal_rx,
                            &mut lease_interval,
                            &mut monitor_interval,
                            session_id,
                            is_reconnect,
                        )
                        .await;
                    if !keep_running || self.shutdown.load(Ordering::Acquire) {
                        break 'outer;
                    }
                    self.log_event(LogEvent::ControlConnectionLost);

                    if connected_at.elapsed() >= self.timing.realtime.stable_reset_duration {
                        backoff_attempt = 0;
                    }
                    let delay = compute_backoff(
                        backoff_attempt,
                        self.timing.realtime.backoff_initial,
                        self.timing.realtime.backoff_max,
                    );
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    if !self
                        .wait_retry_delay(
                            delay,
                            &mut signal_rx,
                            &mut lease_interval,
                            &mut monitor_interval,
                            session_id,
                        )
                        .await
                    {
                        break 'outer;
                    }
                }
                WsConnectOutcome::Unauthorized => {
                    let eng = Arc::clone(&self);
                    let sid = session_id.to_owned();
                    let _ = tokio::task::spawn_blocking(move || eng.handle_revocation(&sid)).await;
                    break 'outer;
                }
                WsConnectOutcome::EndpointUnavailable => {
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    if !self
                        .wait_retry_delay(
                            self.timing.realtime.legacy_backoff,
                            &mut signal_rx,
                            &mut lease_interval,
                            &mut monitor_interval,
                            session_id,
                        )
                        .await
                    {
                        break 'outer;
                    }
                }
                WsConnectOutcome::Retryable => {
                    self.log_event(LogEvent::ControlConnectFailed);
                    let delay = compute_backoff(
                        backoff_attempt,
                        self.timing.realtime.backoff_initial,
                        self.timing.realtime.backoff_max,
                    );
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    if !self
                        .wait_retry_delay(
                            delay,
                            &mut signal_rx,
                            &mut lease_interval,
                            &mut monitor_interval,
                            session_id,
                        )
                        .await
                    {
                        break 'outer;
                    }
                }
            }
        }

        // Shutdown sequence: finalize aggregate traffic + best-effort bounded report flush,
        // then release session-guarded App Group WS lease.
        let eng = Arc::clone(&self);
        let sid = session_id.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            eng.finalize_and_flush_on_shutdown(&sid);
        })
        .await;
        let _ = self.coordination.release_extension_ws_lease(session_id);
    }

    async fn run_connected_ws(
        self: &Arc<Self>,
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        signal_rx: &mut watch::Receiver<WorkerSignal>,
        lease_interval: &mut tokio::time::Interval,
        monitor_interval: &mut tokio::time::Interval,
        session_id: &str,
        is_reconnect: bool,
    ) -> bool {
        let cfg = &self.timing.realtime;
        let write_timeout = cfg.connect_timeout;

        // First heartbeat per connection/reconnect carries privacy-minimal `deviceInfo`
        // (on iOS, `model` is the generic device class; name and modelId are omitted).
        let initial_device_info = resolve_initial_device_info(cfg).await;
        if let Some(hb) = self.build_heartbeat_event(session_id, initial_device_info)
            && let Ok(json) = serde_json::to_string(&hb)
            && !send_ws_text(ws, json, write_timeout).await
        {
            return true;
        }

        let mut config_task: Option<(JoinHandle<ConfigSyncResult>, bool)> = None;
        let mut pending_revision: Option<u64> = None;

        if is_reconnect && !self.shutdown.load(Ordering::Acquire) {
            let eng = Arc::clone(self);
            config_task = Some((
                tokio::task::spawn_blocking(move || eng.perform_session_sync(None)),
                false,
            ));
        }

        let mut heartbeat_interval = tokio::time::interval_at(
            (Instant::now() + cfg.heartbeat_interval).into(),
            cfg.heartbeat_interval,
        );
        heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut ping_interval = tokio::time::interval_at(
            (Instant::now() + cfg.ping_interval).into(),
            cfg.ping_interval,
        );
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut probe_task: Option<(String, JoinHandle<ProbeOutcome>)> = None;

        // Each WebSocket must receive its own authenticated watch request.
        let mut watching = false;
        // Set only by `logs.config`, so an older server never receives an unknown message.
        let mut logs_enabled = false;
        let mut watch_interval = tokio::time::interval(cfg.watch_interval);
        watch_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_rx_at = Instant::now();
        let mut awaiting_pong_since: Option<Instant> = None;
        let mut last_seen_signal = *signal_rx.borrow_and_update();

        loop {
            if self.shutdown.load(Ordering::Acquire) {
                close_ws_best_effort(ws).await;
                return false;
            }

            tokio::select! {
                biased;

                changed = signal_rx.changed() => {
                    if changed.is_err() {
                        close_ws_best_effort(ws).await;
                        return false;
                    }
                    let sig = *signal_rx.borrow_and_update();
                    if sig.shutdown || self.shutdown.load(Ordering::Acquire) {
                        close_ws_best_effort(ws).await;
                        return false;
                    }
                    if sig.wake_seq != last_seen_signal.wake_seq {
                        let eng = Arc::clone(self);
                        let sid = session_id.to_owned();
                        let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                            .await
                            .unwrap_or(false);
                        if !keep_going {
                            close_ws_best_effort(ws).await;
                            return false;
                        }
                        if config_task.is_none() {
                            let eng2 = Arc::clone(self);
                            config_task = Some((
                                tokio::task::spawn_blocking(move || {
                                    eng2.perform_session_sync(None)
                                }),
                                false,
                            ));
                        }
                    }
                    if sig.heartbeat_seq != last_seen_signal.heartbeat_seq
                        && let Some(hb) = self.build_heartbeat_event(session_id, None)
                        && let Ok(json) = serde_json::to_string(&hb)
                        && !send_ws_text(ws, json, write_timeout).await
                    {
                        return true;
                    }
                    last_seen_signal = sig;
                }

                _ = lease_interval.tick() => {
                    if !self.refresh_lease(session_id) {
                        return false;
                    }
                }

                _ = monitor_interval.tick() => {
                    let eng = Arc::clone(self);
                    let sid = session_id.to_owned();
                    let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                        .await
                        .unwrap_or(false);
                    if !keep_going {
                        close_ws_best_effort(ws).await;
                        return false;
                    }
                }

                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Text(text))) => {
                            last_rx_at = Instant::now();
                            awaiting_pong_since = None;
                            match parse_server_event(text.as_str()) {
                                Some(ServerEvent::SessionRevoked) => {
                                    let eng = Arc::clone(self);
                                    let sid = session_id.to_owned();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        eng.handle_revocation(&sid);
                                    })
                                    .await;
                                    close_ws_best_effort(ws).await;
                                    return false;
                                }
                                Some(ServerEvent::ConfigUpdated { revision }) => {
                                    if config_task.is_none() {
                                        let eng = Arc::clone(self);
                                        config_task = Some((
                                            tokio::task::spawn_blocking(move || {
                                                eng.perform_session_sync(Some(revision))
                                            }),
                                            true,
                                        ));
                                    } else {
                                        pending_revision = Some(
                                            pending_revision.map_or(revision, |p| p.max(revision)),
                                        );
                                    }
                                }
                                Some(ServerEvent::Watch { enabled }) => {
                                    if enabled && !watching {
                                        watch_interval.reset_immediately();
                                    }
                                    watching = enabled;
                                }
                                Some(ServerEvent::LogsConfig { debug_ms }) => {
                                    self.runtime_log
                                        .set_debug(0, self.clock.now_ms(), debug_ms);
                                    logs_enabled = true;
                                    if !self.flush_runtime_logs(ws).await {
                                        return true;
                                    }
                                }
                                Some(ServerEvent::Probe(request)) => {
                                    if probe_task.is_none() {
                                        let eng = Arc::clone(self);
                                        let sid = session_id.to_owned();
                                        let id = request.id.clone();
                                        let timeout = request.kind.device_timeout();
                                        let call = tokio::task::spawn_blocking(move || {
                                            eng.run_probe(&sid, &request)
                                        });
                                        probe_task = Some((id, tokio::spawn(async move {
                                            match tokio::time::timeout(timeout, call).await {
                                                Ok(joined) => joined.unwrap_or(Err("failed")),
                                                Err(_) => Err("timeout"),
                                            }
                                        })));
                                    } else if let Ok(json) = serde_json::to_string(
                                        &ClientEvent::probe_result(request.id, Err("busy")),
                                    ) && !send_ws_text(ws, json, write_timeout).await
                                    {
                                        return true;
                                    }
                                }
                                None => {}
                            }
                        }
                        Some(Ok(Message::Ping(_))) => {
                            last_rx_at = Instant::now();
                            awaiting_pong_since = None;
                            if !flush_ws(ws, write_timeout).await {
                                return true;
                            }
                        }
                        Some(Ok(Message::Pong(_)))
                        | Some(Ok(Message::Binary(_)))
                        | Some(Ok(Message::Frame(_))) => {
                            last_rx_at = Instant::now();
                            awaiting_pong_since = None;
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            return true;
                        }
                    }
                }

                outcome = async {
                    match probe_task.as_mut() {
                        Some((_, handle)) => handle.await,
                        None => std::future::pending().await,
                    }
                }, if probe_task.is_some() => {
                    if let Some((id, _)) = probe_task.take()
                        && !self.shutdown.load(Ordering::Acquire)
                        && self.snapshot_access(session_id, true).is_some()
                        && let Ok(json) = serde_json::to_string(&ClientEvent::probe_result(
                            id,
                            outcome.unwrap_or(Err("failed")),
                        ))
                        && !send_ws_text(ws, json, write_timeout).await
                    {
                        return true;
                    }
                }

                sync_res = async {
                    match config_task.as_mut() {
                        Some((handle, _)) => handle.await,
                        None => std::future::pending().await,
                    }
                }, if config_task.is_some() => {
                    let is_pushed = config_task.take().is_some_and(|(_, pushed)| pushed);
                    if self.shutdown.load(Ordering::Acquire) {
                        close_ws_best_effort(ws).await;
                        return false;
                    }
                    match sync_res {
                        Ok(ConfigSyncResult::Applied { revision, changed, .. }) => {
                            if (is_pushed || changed)
                                && revision > 0
                                && let Ok(json) = serde_json::to_string(&ClientEvent::ConfigApplied { revision })
                                && !send_ws_text(ws, json, write_timeout).await
                            {
                                return true;
                            }
                            if let Some(hb) = self.build_heartbeat_event(session_id, None)
                                && let Ok(json) = serde_json::to_string(&hb)
                                && !send_ws_text(ws, json, write_timeout).await
                            {
                                return true;
                            }
                        }
                        Ok(ConfigSyncResult::Failed { revision, failure, .. }) => {
                            if revision > 0
                                && let Ok(json) = serde_json::to_string(&ClientEvent::ConfigFailed { revision, failure })
                                && !send_ws_text(ws, json, write_timeout).await
                            {
                                return true;
                            }
                            if let Some(hb) = self.build_heartbeat_event(session_id, None)
                                && let Ok(json) = serde_json::to_string(&hb)
                                && !send_ws_text(ws, json, write_timeout).await
                            {
                                return true;
                            }
                        }
                        Ok(
                            ConfigSyncResult::Revoked
                            | ConfigSyncResult::Stale
                            | ConfigSyncResult::Shutdown,
                        ) => {
                            close_ws_best_effort(ws).await;
                            return false;
                        }
                        Err(_) => {}
                    }
                    if let Some(next_rev) = pending_revision.take()
                        && !self.shutdown.load(Ordering::Acquire)
                    {
                        let eng = Arc::clone(self);
                        config_task = Some((
                            tokio::task::spawn_blocking(move || {
                                eng.perform_session_sync(Some(next_rev))
                            }),
                            true,
                        ));
                    }
                }

                _ = watch_interval.tick(), if watching => {
                    let engine = Arc::clone(self);
                    let sid = session_id.to_owned();
                    if let Ok(Some(json)) = tokio::task::spawn_blocking(move || engine.live_snapshot(&sid)).await
                        && !self.shutdown.load(Ordering::Acquire)
                        && !send_ws_text(ws, json, write_timeout).await
                    {
                        return true;
                    }
                }

                _ = heartbeat_interval.tick() => {
                    if logs_enabled {
                        if !self.flush_runtime_logs(ws).await {
                            return true;
                        }
                        // Detached, so a slow host never delays heartbeats.
                        let eng = Arc::clone(self);
                        let sid = session_id.to_owned();
                        tokio::task::spawn_blocking(move || eng.log_node_health(&sid));
                    }
                    if let Some(hb) = self.build_heartbeat_event(session_id, None)
                        && let Ok(json) = serde_json::to_string(&hb)
                        && !send_ws_text(ws, json, write_timeout).await
                    {
                        return true;
                    }
                }

                _ = ping_interval.tick() => {
                    if awaiting_pong_since.is_none() && last_rx_at.elapsed() >= cfg.ping_interval {
                        if !send_ws_ping(ws, write_timeout).await {
                            return true;
                        }
                        awaiting_pong_since = Some(Instant::now());
                    }
                }

                _ = async {
                    if let Some(since) = awaiting_pong_since {
                        tokio::time::sleep_until((since + cfg.pong_timeout).into()).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if awaiting_pong_since.is_some() => {
                    self.log_event(LogEvent::ControlHeartbeatTimeout);
                    close_ws_best_effort(ws).await;
                    return true;
                }
            }
        }
    }

    async fn wait_retry_delay(
        self: &Arc<Self>,
        delay: Duration,
        signal_rx: &mut watch::Receiver<WorkerSignal>,
        lease_interval: &mut tokio::time::Interval,
        monitor_interval: &mut tokio::time::Interval,
        session_id: &str,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + delay;
        let mut last_seen = *signal_rx.borrow_and_update();

        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return false;
            }
            tokio::select! {
                biased;
                changed = signal_rx.changed() => {
                    if changed.is_err() {
                        return false;
                    }
                    let sig = *signal_rx.borrow_and_update();
                    if sig.shutdown || self.shutdown.load(Ordering::Acquire) {
                        return false;
                    }
                    if sig.wake_seq != last_seen.wake_seq {
                        // Wake / network change: run monitor immediately and exit backoff to reconnect now.
                        let eng = Arc::clone(self);
                        let sid = session_id.to_owned();
                        return tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                            .await
                            .unwrap_or(false);
                    }
                    last_seen = sig;
                }
                _ = lease_interval.tick() => {
                    if !self.refresh_lease(session_id) {
                        return false;
                    }
                }
                _ = monitor_interval.tick() => {
                    let eng = Arc::clone(self);
                    let sid = session_id.to_owned();
                    let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                        .await
                        .unwrap_or(false);
                    if !keep_going {
                        return false;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    return !self.shutdown.load(Ordering::Acquire);
                }
            }
        }
    }

    async fn run_offline_monitor_loop(
        self: &Arc<Self>,
        signal_rx: &mut watch::Receiver<WorkerSignal>,
        lease_interval: &mut tokio::time::Interval,
        monitor_interval: &mut tokio::time::Interval,
        session_id: &str,
    ) {
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return;
            }
            tokio::select! {
                biased;
                changed = signal_rx.changed() => {
                    if changed.is_err() || signal_rx.borrow_and_update().shutdown || self.shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    let eng = Arc::clone(self);
                    let sid = session_id.to_owned();
                    let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                        .await
                        .unwrap_or(false);
                    if !keep_going {
                        return;
                    }
                }
                _ = lease_interval.tick() => {
                    if !self.refresh_lease(session_id) {
                        return;
                    }
                }
                _ = monitor_interval.tick() => {
                    let eng = Arc::clone(self);
                    let sid = session_id.to_owned();
                    let keep_going = tokio::task::spawn_blocking(move || eng.run_monitor_tick(&sid))
                        .await
                        .unwrap_or(false);
                    if !keep_going {
                        return;
                    }
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal(
    signal_rx: &mut watch::Receiver<WorkerSignal>,
    shutdown_flag: &AtomicBool,
) {
    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        if signal_rx.changed().await.is_err() {
            return;
        }
        if signal_rx.borrow_and_update().shutdown || shutdown_flag.load(Ordering::Acquire) {
            return;
        }
    }
}
