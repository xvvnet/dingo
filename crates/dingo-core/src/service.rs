pub mod realtime;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::runtime_log::{LogEntry, LogEvent, RuntimeLog};
use crate::api::{ApiError, ControlApi};
use crate::config::{
    OperatorConfig, OperatorConfigState, revalidate_cached_config, sha256, validate_config_response,
};
use crate::coordination::{SessionEpoch, SharedCoordinationStore, WS_LEASE_TTL_MS};
use crate::host::HostBridge;
use crate::i18n::Locale;
use crate::probe::{ProbeKind, ProbeRequest, ProbeRow, probe_error};
use crate::service::realtime::{
    ClientEvent, ConfigSyncOutcome, PROBE_CAPABILITIES, RealtimeConfig, RealtimeControl,
    RealtimeCredentials,
};
use crate::storage::{PersistedState, ResourceSourceStore, SecretStore, StateStore};
use crate::telemetry::{FlowTracker, HourlyTracker, TrafficDeltaTracker};
use crate::types::{
    ClientRequest, ConfigFailure, ConfigReason, ConfigResource, ConfigStage, ControlErrorKind,
    DeviceInfo, DiagnosticConnection, FlowRow, HostAction, HostRequest, HostResourceSource,
    HostResponse, Snapshot, TrafficReport, TunnelState, VerifiedConfig,
};

/// How long a status reply can still be attributed to the connect that preceded it, counted from
/// the connect or the last reply showing it still connecting.
const CONNECT_ATTEMPT_TTL_MS: u64 = 2 * 60 * 1000;

/// Background sync interval while signed in (5 minutes).
pub const SYNC_INTERVAL_MS: u64 = 5 * 60 * 1000;
/// Minimum spacing between automatic sync attempts after an error (60 seconds).
pub const SYNC_RETRY_BACKOFF_MS: u64 = 60 * 1000;
/// Refresh window before a verified config expires (10 minutes).
pub const EXPIRY_REFRESH_LEAD_SECS: u64 = 10 * 60;
/// Flush window for aggregate traffic reports while connected with traffic (10 seconds).
pub const REPORT_INTERVAL_MS: u64 = 10 * 1000;
/// Retry backoff between failed report flush attempts on passive status polls (10 seconds).
pub const REPORT_FLUSH_RETRY_MS: u64 = 10 * 1000;
/// Maximum number of queued aggregate reports kept locally while offline.
pub const MAX_PENDING_REPORTS: usize = 256;
/// Maximum number of completed-TCP diagnostic entries per `POST /v1/diagnostics` batch.
pub const MAX_DIAGNOSTIC_BATCH: usize = 32;
/// Maximum serialized wire size for `POST /v1/diagnostics` batches (under server's 64 KiB cap).
pub const MAX_DIAGNOSTIC_PAYLOAD_BYTES: usize = 60 * 1024;
const SESSION_REVOKED_MESSAGE: &str =
    "Session expired or was revoked. Tunnel disconnected; please sign in again.";

/// Clock abstraction for deterministic testing of expiration, sync scheduling, and report intervals.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;

    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

/// System wall-clock implementation.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Platform behavior for managed sessions and cross-process ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePlatformPolicy {
    pub allow_local_flows: bool,
    pub auto_enable_diagnostics_on_login: bool,
    pub allow_remote_diagnostics: bool,
    pub allow_live_watch_flows: bool,
    /// Older mobile sessions could not enable diagnostics. Desktop keeps its existing preference.
    pub migrate_mobile_diagnostics: bool,
    /// Yield `/v1/events` WebSocket ownership whenever the tunnel is active or an external
    /// Packet Tunnel Extension holds an active WS lease (`false` on desktop, `true` on iOS App).
    pub yield_ws_to_extension: bool,
}

impl ServicePlatformPolicy {
    pub fn for_current_target() -> Self {
        if cfg!(target_os = "ios") {
            Self::ios_app()
        } else if cfg!(target_os = "android") {
            Self::android()
        } else {
            Self::desktop()
        }
    }

    pub fn desktop() -> Self {
        Self {
            allow_local_flows: true,
            auto_enable_diagnostics_on_login: true,
            allow_remote_diagnostics: true,
            allow_live_watch_flows: true,
            migrate_mobile_diagnostics: false,
            yield_ws_to_extension: false,
        }
    }

    /// The single :vpn controller owns the engine and both remote channels.
    pub fn android() -> Self {
        Self {
            migrate_mobile_diagnostics: true,
            ..Self::desktop()
        }
    }

    pub fn ios_app() -> Self {
        Self {
            yield_ws_to_extension: true,
            ..Self::android()
        }
    }

    pub fn ios_extension() -> Self {
        Self {
            allow_local_flows: false,
            auto_enable_diagnostics_on_login: false,
            allow_remote_diagnostics: false,
            allow_live_watch_flows: false,
            migrate_mobile_diagnostics: false,
            yield_ws_to_extension: false,
        }
    }
}

#[derive(Debug, Default)]
struct ActiveSession {
    connected_at: u64,
    interval_started_at: u64,
    reported_uploaded: u64,
    reported_downloaded: u64,
    observed_uploaded: u64,
    observed_downloaded: u64,
    revision: u64,
}

#[derive(Debug, Clone, Copy)]
struct ObserveOpts {
    apply_flows: bool,
    baseline_only: bool,
}

/// A connect this process started and has not yet seen succeed or fail.
#[derive(Debug, Clone, Copy)]
struct ConnectAttempt {
    generation: u64,
    revision: u64,
    active_ms: u64,
    seen_connecting: bool,
    /// Stopped connecting without a result, so connecting again is another connection.
    interrupted: bool,
}

/// The engine rejected `revision` while connecting. Held until that revision connects, a newer
/// one replaces it or the session changes, so a reconnecting WebSocket can still report it.
#[derive(Debug, Clone, Copy)]
struct EngineFailure {
    generation: u64,
    revision: u64,
    failure: ConfigFailure,
}

#[derive(Debug)]
struct ServiceState {
    connect_attempt: Option<ConnectAttempt>,
    engine_failure: Option<EngineFailure>,
    persisted: PersistedState,
    token: Option<String>,
    cached_config: Option<VerifiedConfig>,
    last_host: HostResponse,
    last_error: Option<String>,
    last_sync_attempt_ms: Option<u64>,
    last_report_flush_ms: Option<u64>,
    active_session: Option<ActiveSession>,
    traffic_tracker: Option<TrafficDeltaTracker>,
    hourly_tracker: HourlyTracker,
    flow_tracker: FlowTracker,
    has_observed_host: bool,
    diagnostics: bool,
    state_load_failed: bool,
    token_load_failed: bool,
    config_load_failed: bool,
    expired_config_pending_disconnect: bool,
    session_generation: u64,
    auth_transition: bool,
    last_host_observed_at: Option<Instant>,
    /// Last cross-process session epoch observed from `SharedCoordinationStore` (iOS App <-> Ext).
    last_seen_epoch: u64,
}

/// Core Dingo controller orchestrating account auth, Keychain credentials, signed cloud config sync,
/// revocation handling, opt-in aggregate reporting, opt-in session diagnostics, and tunnel
/// host bridge calls.
pub struct DingoService {
    operator: OperatorConfigState,
    api: Arc<dyn ControlApi>,
    host: Arc<dyn HostBridge>,
    state_store: Arc<dyn StateStore>,
    secret_store: Arc<dyn SecretStore>,
    clock: Arc<dyn Clock>,
    policy: ServicePlatformPolicy,
    coordination: Option<SharedCoordinationStore>,
    resource_sources: Option<ResourceSourceStore>,
    op_lock: Mutex<()>,
    state: Mutex<ServiceState>,
    realtime_control: Arc<RealtimeControl>,
    realtime_started: AtomicBool,
    runtime_log: RuntimeLog,
    probe_running: AtomicBool,
}

struct ProbeSlot<'a>(&'a AtomicBool);

impl Drop for ProbeSlot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Drop for DingoService {
    fn drop(&mut self) {
        self.realtime_control.shutdown();
    }
}

impl DingoService {
    pub fn new(
        operator: OperatorConfigState,
        api: Arc<dyn ControlApi>,
        host: Arc<dyn HostBridge>,
        state_store: Arc<dyn StateStore>,
        secret_store: Arc<dyn SecretStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::new_with_options(
            operator,
            api,
            host,
            state_store,
            secret_store,
            clock,
            ServicePlatformPolicy::for_current_target(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_options(
        operator: OperatorConfigState,
        api: Arc<dyn ControlApi>,
        host: Arc<dyn HostBridge>,
        state_store: Arc<dyn StateStore>,
        secret_store: Arc<dyn SecretStore>,
        clock: Arc<dyn Clock>,
        policy: ServicePlatformPolicy,
        coordination: Option<SharedCoordinationStore>,
    ) -> Self {
        let mut init_error: Option<String> = None;

        // Read state, Keychain, and shared session epoch under the cross-process coordination lock
        // so cold-start / server-switch never observes a half-completed revocation or login.
        let epoch_lock = coordination
            .as_ref()
            .and_then(|c| c.lock_session_epoch().ok());
        let can_persist = coordination.is_none() || epoch_lock.is_some();

        let (mut persisted, state_load_failed) = match state_store.load() {
            Ok(p) => (p, false),
            Err(e) => {
                init_error = Some(e);
                (PersistedState::default(), true)
            }
        };

        let (mut token, token_load_failed) = match secret_store.get_token() {
            Ok(t) => (t, false),
            Err(e) => {
                if init_error.is_none() {
                    init_error = Some(e);
                }
                (None, true)
            }
        };

        // Reconcile account and token ONLY when both stores were read cleanly.
        if !state_load_failed && !token_load_failed {
            if token.is_none()
                && (persisted.account.is_some()
                    || persisted.reporting
                    || persisted.diagnostics_auto
                    || persisted.diagnostics_opt_out
                    || !persisted.pending_reports.is_empty())
            {
                persisted.account = None;
                persisted.reporting = false;
                persisted.diagnostics_auto = false;
                persisted.diagnostics_opt_out = false;
                persisted.pending_reports.clear();
                if can_persist {
                    let _ = state_store.save(&persisted);
                }
            } else if token.is_some() && persisted.account.is_none() {
                if can_persist {
                    let _ = secret_store.delete_token();
                    let _ = secret_store.delete_config();
                }
                token = None;
                if persisted.reporting
                    || persisted.diagnostics_auto
                    || persisted.diagnostics_opt_out
                    || !persisted.pending_reports.is_empty()
                {
                    persisted.reporting = false;
                    persisted.diagnostics_auto = false;
                    persisted.diagnostics_opt_out = false;
                    persisted.pending_reports.clear();
                    if can_persist {
                        let _ = state_store.save(&persisted);
                    }
                }
            }
        }

        let (mut cached_config, config_load_failed) = match secret_store.get_config() {
            Ok(cfg) => (cfg, false),
            Err(e) => {
                if init_error.is_none() {
                    init_error = Some(e);
                }
                (None, true)
            }
        };

        let mut expired_config_pending_disconnect = false;

        if !state_load_failed
            && !config_load_failed
            && let (Some(op), Some(cfg)) = (operator.as_configured(), cached_config.as_ref())
        {
            let now_secs = clock.now_secs();
            if revalidate_cached_config(
                cfg,
                &op.config_key,
                &persisted.device_id,
                now_secs,
                persisted.min_revision,
            )
            .is_err()
            {
                if cfg.expires_at <= now_secs {
                    expired_config_pending_disconnect = true;
                }
                cached_config = None;
                if can_persist {
                    let _ = secret_store.delete_config();
                }
            } else if cfg.revision > persisted.min_revision {
                persisted.min_revision = cfg.revision;
                if can_persist {
                    let _ = state_store.save(&persisted);
                }
            }
        }

        if let Some(reason) = operator.misconfiguration_error()
            && init_error.is_none()
        {
            init_error = Some(reason.to_owned());
        }

        let mut hourly_tracker = HourlyTracker::new();
        let initial_diagnostics = if !state_load_failed
            && !token_load_failed
            && token.is_some()
            && let Some(acct) = persisted.account.as_deref()
        {
            if let Ok(saved_hours) = state_store.load_hours(acct) {
                hourly_tracker.load_from(saved_hours, clock.now_ms());
            }
            if policy.migrate_mobile_diagnostics
                && can_persist
                && operator.is_configured()
                && persisted.migrate_mobile_diagnostics()
                && let Err(err) = state_store.save(&persisted)
            {
                init_error = Some(err);
            }
            policy.allow_remote_diagnostics
                && policy.auto_enable_diagnostics_on_login
                && persisted.diagnostics_auto
        } else {
            false
        };

        let last_seen_epoch = epoch_lock
            .as_ref()
            .map(|lock| lock.current_epoch())
            .unwrap_or_else(|| {
                coordination
                    .as_ref()
                    .and_then(SharedCoordinationStore::read_session_epoch)
                    .map_or(0, |e| e.epoch)
            });
        drop(epoch_lock);

        let ws_yielded = policy.yield_ws_to_extension
            && coordination
                .as_ref()
                .is_some_and(|c| c.is_extension_ws_active(clock.now_ms(), WS_LEASE_TTL_MS));

        let initial_session_active = operator.is_configured()
            && !state_load_failed
            && !token_load_failed
            && token.is_some()
            && persisted.account.is_some();
        let initial_generation = u64::from(initial_session_active);
        let realtime_control = Arc::new(RealtimeControl::new(
            initial_generation,
            initial_session_active,
        ));
        if ws_yielded {
            realtime_control.set_ws_yielded(true);
        }

        let service_state = ServiceState {
            persisted,
            token,
            cached_config,
            last_host: HostResponse::default(),
            last_error: init_error,
            last_sync_attempt_ms: None,
            last_report_flush_ms: None,
            active_session: None,
            traffic_tracker: None,
            hourly_tracker,
            flow_tracker: FlowTracker::new(),
            has_observed_host: false,
            diagnostics: initial_diagnostics,
            state_load_failed,
            token_load_failed,
            config_load_failed,
            expired_config_pending_disconnect,
            session_generation: initial_generation,
            connect_attempt: None,
            engine_failure: None,
            auth_transition: false,
            last_host_observed_at: None,
            last_seen_epoch,
        };

        let runtime_log = RuntimeLog::default();
        if expired_config_pending_disconnect && initial_session_active {
            runtime_log.record(
                initial_generation,
                clock.now_ms(),
                LogEvent::TunnelConfigExpired,
            );
        }

        Self {
            runtime_log,
            operator,
            api,
            host,
            state_store,
            secret_store,
            clock,
            policy,
            coordination,
            resource_sources: None,
            op_lock: Mutex::new(()),
            state: Mutex::new(service_state),
            realtime_control,
            realtime_started: AtomicBool::new(false),
            probe_running: AtomicBool::new(false),
        }
    }

    /// Read the device's engine resource source from `store` instead of using the default.
    pub fn with_resource_source_store(mut self, store: ResourceSourceStore) -> Self {
        self.resource_sources = Some(store);
        self
    }

    /// What the engine host needs for its next resource download. `None` when signed out, and on
    /// iOS, whose extension reads the setting and token from shared storage itself.
    fn host_resource_source(&self) -> Option<HostResourceSource> {
        if self.policy.yield_ws_to_extension {
            return None;
        }
        let source = self
            .resource_sources
            .as_ref()
            .and_then(|store| store.load().ok())
            .unwrap_or_default();
        let server_url = &self.operator.as_configured()?.api_url;
        let st = self.state.lock().ok()?;
        Some(HostResourceSource::new(source, server_url, st.token.as_deref()?))
    }

    /// Hand a changed resource source to the running engine. Its next download uses it.
    pub(crate) fn apply_resource_source(&self) -> Result<(), String> {
        let _guard = self
            .op_lock
            .lock()
            .map_err(|_| "Dingo internal operation lock failed.".to_owned())?;
        let Some(resource_source) = self.host_resource_source() else {
            return Ok(());
        };
        let now_ms = self.clock.now_ms();
        let request = {
            let st = self
                .state
                .lock()
                .map_err(|_| "Dingo internal state lock failed.".to_owned())?;
            let diagnostics = self.policy.allow_remote_diagnostics && st.diagnostics;
            let (revision, expires_at) = self
                .valid_renewal_deadline(&st, now_ms / 1000)
                .map_or((None, None), |(r, e)| (Some(r), Some(e)));
            HostRequest {
                resource_source: Some(resource_source),
                ..HostRequest::status_with_renewal(diagnostics, revision, expires_at)
            }
        };
        let Some(mut reply) = self.request_host(0, request) else {
            return Ok(()); // The session was replaced: its next connect carries the setting.
        };
        // A stopped tunnel has nothing to update. A running one answers as connected.
        let failure = (reply.state == TunnelState::Connected)
            .then(|| reply.error.clone())
            .flatten();
        reply.connections.clear();
        let yielded = self.sync_ws_yield_state(reply.state, now_ms);
        if let Ok(mut st) = self.state.lock() {
            let baseline_only = !st.has_observed_host;
            self.observe_host_response(
                &mut st,
                reply,
                now_ms,
                ObserveOpts {
                    apply_flows: true,
                    baseline_only,
                },
                yielded,
            );
        }
        failure.map_or(Ok(()), Err)
    }

    pub fn start_realtime(self: &Arc<Self>) {
        self.start_realtime_with_config(RealtimeConfig::default());
    }

    pub fn start_realtime_with_config(self: &Arc<Self>, config: RealtimeConfig) {
        if !self.operator.is_configured() {
            return;
        }
        if self.realtime_started.swap(true, Ordering::AcqRel) {
            return;
        }
        realtime::spawn_worker(
            Arc::downgrade(self),
            Arc::clone(&self.realtime_control),
            config,
        );
    }

    pub(crate) fn shutdown_realtime(&self) {
        self.realtime_control.shutdown();
    }

    fn scope_fingerprint(&self) -> String {
        self.operator
            .as_configured()
            .map(OperatorConfig::scope_fingerprint)
            .unwrap_or_else(|| "unconfigured".to_owned())
    }

    fn is_signed_in_state(&self, st: &ServiceState) -> bool {
        self.operator.is_configured()
            && !st.state_load_failed
            && !st.token_load_failed
            && st.token.is_some()
            && st.persisted.account.is_some()
    }

    /// Publish this service's actual session state to the shared `SessionEpoch` file and align
    /// `last_seen_epoch` with it (used during operator switches so the final epoch always reflects
    /// the newly active server's real session rather than a retiring server's logout).
    pub(crate) fn publish_current_session_epoch(
        &self,
        fallback_coord: Option<&SharedCoordinationStore>,
    ) {
        let Some(coord) = self.coordination.as_ref().or(fallback_coord) else {
            return;
        };
        let Ok(mut lock) = coord.lock_session_epoch() else {
            return;
        };
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let scope_fp = self.scope_fingerprint();
        let signed_in = self.is_signed_in_state(&st);
        let account = signed_in.then(|| st.persisted.account.clone()).flatten();
        if let Ok(ep) = lock.publish(
            &scope_fp,
            account.as_deref(),
            signed_in,
            false,
            self.clock.now_ms(),
        ) {
            st.last_seen_epoch = ep.epoch;
        }
    }

    /// Ensure the shared `SessionEpoch` does not hold a stale scope or contradictory session state
    /// after cold initialization, without bumping the epoch when it already matches (so an already
    /// connected iOS Tunnel Extension is never disturbed by app launch).
    pub(crate) fn reconcile_initial_shared_epoch(
        &self,
        fallback_coord: Option<&SharedCoordinationStore>,
    ) {
        let Some(coord) = self.coordination.as_ref().or(fallback_coord) else {
            return;
        };
        let Ok(mut lock) = coord.lock_session_epoch() else {
            return;
        };
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let scope_fp = self.scope_fingerprint();
        if st.state_load_failed || st.token_load_failed {
            if let Some(ep) = lock.read()
                && ep.scope_fingerprint == scope_fp
            {
                st.last_seen_epoch = ep.epoch;
            }
            return;
        }
        let signed_in = self.is_signed_in_state(&st);
        let account = signed_in.then(|| st.persisted.account.clone()).flatten();
        match lock.read() {
            Some(ep)
                if ep.scope_fingerprint == scope_fp
                    && ep.signed_in == signed_in
                    && ep.account == account
                    && !(signed_in && ep.revoked) =>
            {
                st.last_seen_epoch = ep.epoch;
            }
            Some(_) => {
                if let Ok(ep) = lock.publish(
                    &scope_fp,
                    account.as_deref(),
                    signed_in,
                    false,
                    self.clock.now_ms(),
                ) {
                    st.last_seen_epoch = ep.epoch;
                }
            }
            None if signed_in => {
                if let Ok(ep) = lock.publish(
                    &scope_fp,
                    account.as_deref(),
                    true,
                    false,
                    self.clock.now_ms(),
                ) {
                    st.last_seen_epoch = ep.epoch;
                }
            }
            None => {}
        }
    }

    /// Directly inspect whether this service's realtime worker is currently yielding WebSocket
    /// ownership to the Packet Tunnel Extension.
    pub fn is_ws_yielded(&self) -> bool {
        self.realtime_control.is_ws_yielded()
    }

    /// Evaluate and update WebSocket ownership yield state based on tunnel state + App Group lease.
    fn sync_ws_yield_state(&self, tunnel_state: TunnelState, now_ms: u64) -> bool {
        if !self.policy.yield_ws_to_extension {
            return false;
        }
        let tunnel_active = matches!(
            tunnel_state,
            TunnelState::Connecting | TunnelState::Connected | TunnelState::Disconnecting
        );
        let lease_active = self
            .coordination
            .as_ref()
            .is_some_and(|c| c.is_extension_ws_active(now_ms, WS_LEASE_TTL_MS));
        let yielded = tunnel_active || lease_active;
        self.realtime_control.set_ws_yielded(yielded);
        yielded
    }

    /// Synchronize in-memory state when the Packet Tunnel Extension mutates shared App Group
    /// metadata or shared Keychain (e.g., background config refresh, background revocation, or
    /// background hourly traffic updates while the App was suspended).
    fn reconcile_external_shared_state_locked(&self) {
        if self.coordination.is_none() {
            return;
        }
        let now_ms = self.clock.now_ms();

        // 1. Check cross-process session epoch for extension-triggered revocation or external sign-out.
        if let Ok(mut st) = self.state.lock()
            && let Some(ep) = self.unreconciled_sign_out(st.last_seen_epoch)
        {
            st.last_seen_epoch = ep.epoch;
            if st.token.is_some() {
                // Extension revoked session or another instance signed out.
                self.begin_auth_transition(&mut st);
                st.token = None;
                st.last_host = HostResponse::default();
                st.last_host_observed_at = None;
                st.has_observed_host = false;
                st.cached_config = None;
                st.active_session = None;
                st.traffic_tracker = None;
                st.flow_tracker.clear();
                st.hourly_tracker.clear();
                st.diagnostics = false;
                st.expired_config_pending_disconnect = false;
                st.persisted.account = None;
                st.persisted.reporting = false;
                st.persisted.diagnostics_auto = false;
                st.persisted.diagnostics_opt_out = false;
                st.persisted.min_revision = 0;
                st.persisted.pending_reports.clear();
                if ep.revoked {
                    st.last_error = Some(SESSION_REVOKED_MESSAGE.to_owned());
                }
                self.finish_auth_transition(&mut st);
            }
        }

        // 2. While extension holds WS/tunnel ownership, refresh non-secret persisted state
        //    (min_revision, hourly totals) and verified cached config from shared storage so the
        //    App UI reflects background updates made by the Extension without racing its writes.
        if self.policy.yield_ws_to_extension && !self.session_superseded() {
            let signed_in_acct = self.state.lock().ok().and_then(|st| {
                (st.token.is_some() && !st.state_load_failed).then(|| st.persisted.account.clone())
            }).flatten();
            if let Some(acct) = signed_in_acct {
                if let Ok(disk_hours) = self.state_store.load_hours(&acct)
                    && let Ok(mut st) = self.state.lock()
                {
                    st.hourly_tracker.load_from(disk_hours, now_ms);
                }
                if let Ok(Some(disk_cfg)) = self.secret_store.get_config()
                    && let Some(op) = self.operator.as_configured()
                    && let Ok(mut st) = self.state.lock()
                    && st
                        .cached_config
                        .as_ref()
                        .is_none_or(|cur| disk_cfg.revision > cur.revision || disk_cfg.expires_at > cur.expires_at)
                    && revalidate_cached_config(
                        &disk_cfg,
                        &op.config_key,
                        &st.persisted.device_id,
                        now_ms / 1000,
                        st.persisted.min_revision,
                    )
                    .is_ok()
                {
                    st.persisted.min_revision = st.persisted.min_revision.max(disk_cfg.revision);
                    st.cached_config = Some(disk_cfg);
                }
            }
        }
    }

    /// A logout or revocation of this scope that another process published and this service has
    /// not applied to its own state yet.
    fn unreconciled_sign_out(&self, last_seen_epoch: u64) -> Option<SessionEpoch> {
        let ep = self.coordination.as_ref()?.read_session_epoch()?;
        (!ep.signed_in
            && ep.epoch > last_seen_epoch
            && ep.scope_fingerprint == self.scope_fingerprint())
        .then_some(ep)
    }

    fn begin_auth_transition(&self, st: &mut ServiceState) {
        st.auth_transition = true;
        self.runtime_log.clear();
        st.session_generation = self.realtime_control.begin_auth_transition();
    }

    fn finish_auth_transition(&self, st: &mut ServiceState) {
        st.auth_transition = false;
        let active = self.is_signed_in_state(st);
        st.session_generation = self.realtime_control.finish_auth_transition(active);
    }

    fn effective_revision(st: &ServiceState) -> u64 {
        if st.last_host.revision > 0 {
            st.last_host.revision
        } else {
            st.cached_config.as_ref().map_or(0, |c| c.revision)
        }
    }

    /// Synchronously reconcile cached host state, session accounting, and realtime heartbeat
    /// after an external tunnel lifecycle change (e.g. Android OS VPN revoke or expiry disconnect).
    pub fn reconcile_host_state(&self) {
        if let Ok(_guard) = self.op_lock.lock() {
            let _ = self.handle_status_locked(0);
        }
    }

    /// Compatibility entry point for JSON callers.
    pub fn handle_request_json(&self, raw: &str) -> String {
        let mut snap = self.handle_payload(raw);
        snap.localize_error(Locale::from_request_json(raw));
        snap.to_json_string()
    }

    pub(crate) fn handle_payload(&self, raw: &str) -> Snapshot {
        #[derive(serde::Deserialize)]
        struct Payload {
            #[serde(default, rename = "requestId")]
            request_id: u64,
            #[serde(flatten)]
            request: ClientRequest,
        }
        match serde_json::from_str::<Payload>(raw) {
            Ok(payload) => self.handle_request_with_context(payload.request, payload.request_id),
            Err(error) => {
                let mut snap = self.current_snapshot();
                snap.request_id = serde_json::from_str::<serde_json::Value>(raw)
                    .ok()
                    .and_then(|value| value.get("requestId").and_then(serde_json::Value::as_u64))
                    .unwrap_or_default();
                snap.error = Some(format!("Invalid request payload: {error}"));
                snap.error_kind = Some(ControlErrorKind::InvalidRequest);
                snap
            }
        }
    }

    // No status dispatch, list snapshots, accounting or control-plane work on the UI sampler.
    // The host may run concurrently with a status refresh. Never accept another tunnel's counters.
    pub(crate) fn traffic(&self, request_id: u64) -> Option<HostResponse> {
        let session = || {
            let st = self.state.try_lock().ok()?;
            if st.auth_transition
                || st.state_load_failed
                || st.token.is_none()
                || st.persisted.account.is_none()
                || st.last_host.state != TunnelState::Connected
            {
                return None;
            }
            Some((
                st.session_generation,
                st.last_seen_epoch,
                st.last_host.connected_at?,
            ))
        };
        let before = session()?;
        let mut sample = self.request_host(request_id, HostRequest::traffic())?;
        if sample.state != TunnelState::Connected
            || sample.error.is_some()
            || sample.sampled_at.is_none()
            || sample.connected_at != Some(before.2)
            || session()? != before
        {
            return None;
        }
        sample.session_epoch = before.1;
        Some(sample)
    }

    pub fn handle_request(&self, req: ClientRequest) -> Snapshot {
        self.handle_request_with_context(req, 0)
    }

    /// Keep correlation local to the request, including reads served while another call is busy.
    pub fn handle_request_with_context(&self, req: ClientRequest, request_id: u64) -> Snapshot {
        let mut snapshot = self.dispatch(req, request_id);
        snapshot.request_id = request_id;
        snapshot
    }

    fn dispatch(&self, req: ClientRequest, request_id: u64) -> Snapshot {
        if matches!(req, ClientRequest::Status) {
            return match self.op_lock.try_lock() {
                Ok(_guard) => self.handle_status_locked(request_id),
                Err(TryLockError::WouldBlock) => self.current_snapshot(),
                Err(TryLockError::Poisoned(_)) => Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal operation lock failed.",
                ),
            };
        }

        let Ok(_guard) = self.op_lock.lock() else {
            return Snapshot::error_snapshot(
                self.operator.is_configured(),
                "Dingo internal operation lock failed.",
            );
        };

        match req {
            ClientRequest::Status => self.handle_status_locked(request_id),
            ClientRequest::Login { email, password } => {
                self.handle_login_locked(request_id, &email, &password)
            }
            ClientRequest::Connect => self.handle_connect_locked(request_id),
            ClientRequest::Disconnect => self.handle_disconnect_locked(request_id),
            ClientRequest::Sync => self.handle_sync_locked(request_id, true),
            ClientRequest::Logout => self.handle_logout_locked(request_id),
            ClientRequest::Reporting { enabled } => {
                self.handle_set_reporting_locked(request_id, enabled)
            }
            ClientRequest::Diagnostics { enabled } => {
                self.handle_set_diagnostics_locked(request_id, enabled)
            }
        }
    }

    // The extension can revoke a session while the app is waiting on the network or NE.
    fn session_superseded(&self) -> bool {
        let Some(epoch) = self
            .coordination
            .as_ref()
            .and_then(SharedCoordinationStore::read_session_epoch)
        else {
            return false;
        };
        let scope_fp = self.scope_fingerprint();
        self.state
            .lock()
            .is_ok_and(|st| epoch.scope_fingerprint != scope_fp || epoch.epoch > st.last_seen_epoch)
    }

    fn epoch_lock_owns_session(
        &self,
        lock: &crate::coordination::SessionEpochLock<'_>,
        expected_epoch: u64,
    ) -> bool {
        let scope_fp = self.scope_fingerprint();
        match lock.read() {
            Some(ep) => ep.scope_fingerprint == scope_fp && ep.epoch == expected_epoch,
            None => expected_epoch == 0,
        }
    }

    fn request_host(&self, request_id: u64, mut request: HostRequest) -> Option<HostResponse> {
        if matches!(request.action, HostAction::Connect | HostAction::Reload) {
            request.resource_source = self.host_resource_source();
        }
        if self.coordination.is_none() {
            return Some(self.host.request(&request));
        }
        if request.action != HostAction::Status && self.session_superseded() {
            return None;
        }
        // Reserve a separate range of exact JS integers for background IPC without a UI parent.
        static BACKGROUND_ID: AtomicU64 = AtomicU64::new(1 << 52);
        let id = if request_id == 0 {
            BACKGROUND_ID.fetch_add(1, Ordering::Relaxed)
        } else {
            request_id
        };
        let epoch = self.state.lock().ok()?.last_seen_epoch;
        request.request_id = Some(id);
        request.session_epoch = Some(epoch);
        let reply = self.host.request(&request);
        // Legacy hosts omit correlation. Never apply a mismatched reply, even its counters.
        if !reply.answers(id, epoch) || self.session_superseded() {
            return None;
        }
        Some(reply)
    }

    fn stale_snapshot(&self) -> Snapshot {
        self.reconcile_external_shared_state_locked();
        let mut snapshot = self.current_snapshot();
        if snapshot.error_kind != Some(ControlErrorKind::Revoked) {
            snapshot.error_kind = Some(ControlErrorKind::StaleSession);
            snapshot.error = Some("Stale session. Tunnel control state changed.".to_owned());
        }
        snapshot
    }

    fn try_recover_storage_locked(&self) {
        let (need_state, need_token, need_config) = {
            let Ok(st) = self.state.lock() else {
                return;
            };
            (
                st.state_load_failed,
                st.token_load_failed,
                st.config_load_failed,
            )
        };

        if !need_state && !need_token && !need_config {
            return;
        }

        let epoch_lock = match self.coordination.as_ref() {
            Some(coord) => match coord.lock_session_epoch() {
                Ok(lock) => Some(lock),
                Err(_) => return,
            },
            None => None,
        };
        if let Some(lock) = epoch_lock.as_ref()
            && let Some(ep) = lock.read()
        {
            let scope_fp = self.scope_fingerprint();
            let superseded = self
                .state
                .lock()
                .ok()
                .is_some_and(|st| ep.scope_fingerprint != scope_fp || ep.epoch > st.last_seen_epoch);
            if superseded {
                return;
            }
        }

        let state_res = if need_state {
            Some(self.state_store.load())
        } else {
            None
        };
        let token_res = if need_token {
            Some(self.secret_store.get_token())
        } else {
            None
        };
        let config_res = if need_config {
            Some(self.secret_store.get_config())
        } else {
            None
        };

        let mut delete_orphan_secrets = false;
        let mut delete_invalid_config = false;

        {
            let Ok(mut st) = self.state.lock() else {
                return;
            };

            let prev_active = self.operator.is_configured()
                && !st.state_load_failed
                && !st.token_load_failed
                && st.token.is_some()
                && st.persisted.account.is_some();
            let prev_token = st.token.clone();

            let mut latest_err: Option<String> = None;

            if let Some(res) = state_res {
                match res {
                    Ok(p) => {
                        st.persisted = p;
                        st.state_load_failed = false;
                    }
                    Err(e) => {
                        latest_err = Some(e);
                    }
                }
            }

            if let Some(res) = token_res {
                match res {
                    Ok(t) => {
                        st.token = t;
                        st.token_load_failed = false;
                    }
                    Err(e) => {
                        if latest_err.is_none() {
                            latest_err = Some(e);
                        }
                    }
                }
            }

            if let Some(res) = config_res {
                match res {
                    Ok(cfg) => {
                        st.cached_config = cfg;
                        st.config_load_failed = false;
                    }
                    Err(e) => {
                        if latest_err.is_none() {
                            latest_err = Some(e);
                        }
                    }
                }
            }

            if !st.state_load_failed && !st.token_load_failed {
                if st.token.is_none()
                    && (st.persisted.account.is_some()
                        || st.persisted.reporting
                        || st.persisted.diagnostics_auto
                        || st.persisted.diagnostics_opt_out
                        || !st.persisted.pending_reports.is_empty())
                {
                    st.persisted.account = None;
                    st.persisted.reporting = false;
                    st.persisted.diagnostics_auto = false;
                    st.persisted.diagnostics_opt_out = false;
                    st.persisted.pending_reports.clear();
                    st.diagnostics = false;
                    st.active_session = None;
                    st.traffic_tracker = None;
                    st.hourly_tracker.clear();
                    st.flow_tracker.clear();
                    let _ = self.state_store.save(&st.persisted);
                } else if st.token.is_some() && st.persisted.account.is_none() {
                    st.token = None;
                    st.cached_config = None;
                    st.diagnostics = false;
                    st.active_session = None;
                    st.traffic_tracker = None;
                    st.hourly_tracker.clear();
                    st.flow_tracker.clear();
                    delete_orphan_secrets = true;
                    if st.persisted.reporting
                        || st.persisted.diagnostics_auto
                        || st.persisted.diagnostics_opt_out
                        || !st.persisted.pending_reports.is_empty()
                    {
                        st.persisted.reporting = false;
                        st.persisted.diagnostics_auto = false;
                        st.persisted.diagnostics_opt_out = false;
                        st.persisted.pending_reports.clear();
                        let _ = self.state_store.save(&st.persisted);
                    }
                } else if st.token.is_some()
                    && let Some(acct) = st.persisted.account.clone()
                {
                    if self.policy.migrate_mobile_diagnostics
                        && self.operator.is_configured()
                        && st.persisted.migrate_mobile_diagnostics()
                        && let Err(err) = self.state_store.save(&st.persisted)
                    {
                        latest_err = Some(err);
                    }
                    if self.policy.allow_remote_diagnostics
                        && self.policy.auto_enable_diagnostics_on_login
                        && st.persisted.diagnostics_auto
                    {
                        st.diagnostics = true;
                    }
                    if st.hourly_tracker.is_empty()
                        && let Ok(saved_hours) = self.state_store.load_hours(&acct)
                    {
                        st.hourly_tracker.load_from(saved_hours, self.clock.now_ms());
                    }
                }
            }

            if !st.state_load_failed
                && !st.config_load_failed
                && let (Some(op), Some(cfg)) =
                    (self.operator.as_configured(), st.cached_config.as_ref())
            {
                let now_secs = self.clock.now_secs();
                if revalidate_cached_config(
                    cfg,
                    &op.config_key,
                    &st.persisted.device_id,
                    now_secs,
                    st.persisted.min_revision,
                )
                .is_err()
                {
                    if cfg.expires_at <= now_secs {
                        st.expired_config_pending_disconnect = true;
                        self.log_event(&st, LogEvent::TunnelConfigExpired);
                    }
                    st.cached_config = None;
                    delete_invalid_config = true;
                } else if cfg.revision > st.persisted.min_revision {
                    st.persisted.min_revision = cfg.revision;
                    let _ = self.state_store.save(&st.persisted);
                }
            }

            if let Some(err) = latest_err {
                st.last_error = Some(err);
            } else if !st.state_load_failed && !st.token_load_failed && !st.config_load_failed {
                st.last_error = self.operator.misconfiguration_error().map(str::to_owned);
            }

            let now_active = self.operator.is_configured()
                && !st.state_load_failed
                && !st.token_load_failed
                && st.token.is_some()
                && st.persisted.account.is_some();
            if now_active
                && let Some(lock) = epoch_lock.as_ref()
                && let Some(ep) = lock.read()
                && ep.signed_in
                && ep.scope_fingerprint == self.scope_fingerprint()
                && ep.account == st.persisted.account
            {
                st.last_seen_epoch = st.last_seen_epoch.max(ep.epoch);
            }
            if now_active != prev_active || st.token != prev_token {
                self.finish_auth_transition(&mut st);
            }
        }

        if delete_orphan_secrets {
            let _ = self.secret_store.delete_token();
            let _ = self.secret_store.delete_config();
        } else if delete_invalid_config {
            let _ = self.secret_store.delete_config();
        }
    }

    fn current_snapshot(&self) -> Snapshot {
        let Ok(st) = self.state.lock() else {
            return Snapshot::error_snapshot(
                self.operator.is_configured(),
                "Dingo internal state lock failed.",
            );
        };
        self.build_snapshot(&st)
    }

    fn build_snapshot(&self, st: &ServiceState) -> Snapshot {
        // Replies served while `op_lock` is busy cannot reconcile, but must not expose a session
        // that is already signed out. Redact only the reply: the running operation detects that it
        // was superseded through `last_seen_epoch`, and the next locked request clears the state.
        if st.token.is_some()
            && let Some(ep) = self.unreconciled_sign_out(st.last_seen_epoch)
        {
            let mut snap = Snapshot::disconnected(self.operator.is_configured());
            snap.session_epoch = ep.epoch;
            if ep.revoked {
                snap.error_kind = Some(ControlErrorKind::Revoked);
                snap.error = Some(SESSION_REVOKED_MESSAGE.to_owned());
            }
            return snap;
        }

        let connected_at = match st.last_host.state {
            TunnelState::Connected | TunnelState::Disconnecting => st.last_host.connected_at,
            _ => None,
        };

        let revision = Self::effective_revision(st);

        let error = st
            .last_error
            .clone()
            .or_else(|| st.last_host.error.clone());
        let error_kind = error.as_deref().map(|message| {
            if st.last_host.error.as_deref() == Some(message)
                && let Some(kind) = st.last_host.error_kind
            {
                return kind;
            }
            crate::types::classify_control_error(message)
        });

        let authenticated =
            st.persisted.account.is_some() && st.token.is_some() && !st.state_load_failed;
        let (active_tcp, hours, flows, partial) = if authenticated {
            let active = if st.last_host.state == TunnelState::Connected {
                if self.policy.allow_local_flows {
                    st.flow_tracker.active_tcp()
                } else {
                    st.last_host.active_tcp
                }
            } else {
                0
            };
            (
                active,
                st.hourly_tracker.snapshot(self.clock.now_ms()),
                if self.policy.allow_local_flows {
                    st.flow_tracker.snapshot()
                } else {
                    Vec::new()
                },
                if self.policy.allow_local_flows {
                    st.flow_tracker.is_partial()
                } else {
                    false
                },
            )
        } else {
            (0, Vec::new(), Vec::new(), false)
        };

        Snapshot {
            request_id: 0,
            session_epoch: st.last_seen_epoch,
            configured: self.operator.is_configured(),
            account: st.persisted.account.clone(),
            state: st.last_host.state,
            uploaded: st.last_host.uploaded,
            downloaded: st.last_host.downloaded,
            connected_at,
            revision,
            reporting: st.persisted.reporting,
            diagnostics: st.diagnostics,
            error,
            error_kind,
            active_tcp,
            hours,
            flows,
            partial,
        }
    }

    fn require_operator(&self) -> Result<&OperatorConfig, String> {
        self.operator.as_configured().ok_or_else(|| {
            self.operator
                .unconfigured_reason()
                .unwrap_or("Dingo operator endpoint is not configured.")
                .to_owned()
        })
    }

    fn valid_renewal_deadline(&self, st: &ServiceState, now_secs: u64) -> Option<(u64, u64)> {
        let op = self.operator.as_configured()?;
        if st.token.is_none() || st.state_load_failed {
            return None;
        }
        let cfg = st.cached_config.as_ref()?;
        if st.last_host.revision > 0 && st.last_host.revision != cfg.revision {
            return None;
        }
        revalidate_cached_config(
            cfg,
            &op.config_key,
            &st.persisted.device_id,
            now_secs,
            st.persisted.min_revision,
        )
        .ok()?;
        Some((cfg.revision, cfg.expires_at))
    }

    fn handle_status_locked(&self, request_id: u64) -> Snapshot {
        self.try_recover_storage_locked();
        self.reconcile_external_shared_state_locked();

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let (diag_requested, renewal_rev, renewal_exp) = {
            let Ok(st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            let diag = self.policy.allow_remote_diagnostics
                && st.diagnostics
                && st.token.is_some()
                && self.operator.is_configured();
            let (rev, exp) = match self.valid_renewal_deadline(&st, now_secs) {
                Some((r, e)) => (Some(r), Some(e)),
                None => (None, None),
            };
            (diag, rev, exp)
        };

        let Some(mut host_resp) = self.request_host(
            request_id,
            HostRequest::status_with_renewal(diag_requested, renewal_rev, renewal_exp),
        ) else {
            return self.stale_snapshot();
        };
        let diagnostic_batch = if diag_requested {
            std::mem::take(&mut host_resp.connections)
        } else {
            host_resp.connections.clear();
            Vec::new()
        };

        let extension_owns_control = self.sync_ws_yield_state(host_resp.state, now_ms);

        let (should_sync, should_flush_reports, check_expiry, diag_to_send, auth_snapshot) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };

            let prev_state = st.last_host.state;
            let baseline_only = !st.has_observed_host;
            self.observe_host_response(
                &mut st,
                host_resp,
                now_ms,
                ObserveOpts {
                    apply_flows: true,
                    baseline_only,
                },
                extension_owns_control,
            );

            if matches!(
                prev_state,
                TunnelState::Connected | TunnelState::Disconnecting | TunnelState::Connecting
            ) && matches!(
                st.last_host.state,
                TunnelState::Disconnected | TunnelState::Error
            ) && !st.persisted.diagnostics_auto
            {
                st.diagnostics = false;
            }
            if matches!(
                st.last_host.state,
                TunnelState::Disconnected | TunnelState::Error
            ) {
                st.expired_config_pending_disconnect = false;
            }

            if !self.operator.is_configured() {
                st.last_error = self.operator.misconfiguration_error().map(str::to_owned);
            }

            let signed_in =
                st.token.is_some() && self.operator.is_configured() && !st.state_load_failed;
            let active_tunnel = matches!(
                st.last_host.state,
                TunnelState::Connected | TunnelState::Connecting
            );
            let config_expired = st
                .cached_config
                .as_ref()
                .is_some_and(|c| c.expires_at <= now_secs);
            let needs_expiry_check =
                config_expired || (active_tunnel && st.expired_config_pending_disconnect);

            // When the iOS Tunnel Extension actively owns control plane (WS lease + background
            // sync/reporting), the App avoids competing passive syncs and report flushes.
            let sync_due = !extension_owns_control
                && signed_in
                && (needs_expiry_check || self.is_background_sync_due(&st, now_ms));
            let flush_due = !extension_owns_control
                && signed_in
                && st.persisted.reporting
                && !st.persisted.pending_reports.is_empty()
                && st
                    .last_report_flush_ms
                    .is_none_or(|t| now_ms.saturating_sub(t) >= REPORT_FLUSH_RETRY_MS);

            let diag_payload = if !extension_owns_control
                && signed_in
                && self.policy.allow_remote_diagnostics
                && st.diagnostics
                && st.last_host.state == TunnelState::Connected
                && !diagnostic_batch.is_empty()
            {
                st.token.clone().map(|tok| (tok, diagnostic_batch))
            } else {
                None
            };

            if sync_due {
                st.last_sync_attempt_ms = Some(now_ms);
            }

            let snap = self.build_snapshot(&st);
            (
                sync_due,
                flush_due,
                needs_expiry_check && !extension_owns_control,
                diag_payload,
                snap,
            )
        };

        if !should_sync && !should_flush_reports && !check_expiry && diag_to_send.is_none() {
            return auth_snapshot;
        }

        if let Some((token, batch)) = diag_to_send {
            self.send_diagnostics_best_effort_locked(request_id, &token, &batch);
        }

        if should_sync
            && matches!(
                self.perform_sync_locked(request_id, false),
                Err(SyncFailure::StaleSession)
            )
        {
            return self.stale_snapshot();
        }

        if check_expiry || should_sync {
            self.enforce_config_expiry_locked(request_id);
        }

        if should_flush_reports {
            self.flush_pending_reports_locked(request_id);
        }

        self.current_snapshot()
    }

    fn is_background_sync_due(&self, st: &ServiceState, now_ms: u64) -> bool {
        let now_secs = now_ms / 1000;

        if let Some(last_attempt) = st.last_sync_attempt_ms {
            let elapsed = now_ms.saturating_sub(last_attempt);
            if elapsed < SYNC_RETRY_BACKOFF_MS {
                return false;
            }
            let live_rev_stale = st.last_host.state == TunnelState::Connected
                && st.last_host.revision > 0
                && st
                    .cached_config
                    .as_ref()
                    .is_some_and(|cfg| cfg.revision > st.last_host.revision);
            let healthy_config = !live_rev_stale
                && st.cached_config.as_ref().is_some_and(|cfg| {
                    cfg.expires_at > now_secs.saturating_add(EXPIRY_REFRESH_LEAD_SECS)
                });
            if healthy_config && elapsed < SYNC_INTERVAL_MS {
                return false;
            }
        }
        true
    }

    fn enforce_config_expiry_locked(&self, request_id: u64) {
        if self.session_superseded() {
            return;
        }
        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let (need_disconnect, need_purge_config, expected_epoch) = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            let is_expired = st
                .cached_config
                .as_ref()
                .is_some_and(|cfg| cfg.expires_at <= now_secs);
            let active_tunnel = matches!(
                st.last_host.state,
                TunnelState::Connected | TunnelState::Connecting
            );
            let startup_expired_active = active_tunnel && st.expired_config_pending_disconnect;

            if !is_expired && !startup_expired_active {
                return;
            }

            let expected_epoch = st.last_seen_epoch;
            if active_tunnel {
                self.finalize_active_session(&mut st, now_ms);
                if !st.persisted.diagnostics_auto {
                    st.diagnostics = false;
                }
                st.cached_config = None;
                st.expired_config_pending_disconnect = false;
                (true, is_expired, expected_epoch)
            } else {
                st.cached_config = None;
                st.expired_config_pending_disconnect = false;
                (false, is_expired, expected_epoch)
            }
        };

        if need_purge_config {
            if let Some(coord) = self.coordination.as_ref() {
                if let Ok(lock) = coord.lock_session_epoch()
                    && self.epoch_lock_owns_session(&lock, expected_epoch)
                {
                    let _ = self.secret_store.delete_config();
                }
            } else {
                let _ = self.secret_store.delete_config();
            }
        }

        if need_disconnect {
            let Some(disc_resp) = self.request_host(request_id, HostRequest::disconnect()) else {
                return;
            };
            let after_ms = self.clock.now_ms();
            let yielded = self.sync_ws_yield_state(disc_resp.state, after_ms);
            if let Ok(mut st) = self.state.lock() {
                self.observe_host_response(
                    &mut st,
                    disc_resp,
                    after_ms,
                    ObserveOpts {
                        apply_flows: false,
                        baseline_only: false,
                    },
                    yielded,
                );
                if !st.persisted.diagnostics_auto {
                    st.diagnostics = false;
                }
                let msg = match st.last_error.take() {
                    Some(prev) if !prev.trim().is_empty() => format!(
                        "Configuration expired and could not be renewed ({prev}). Tunnel disconnected."
                    ),
                    _ => "Configuration expired and could not be renewed. Tunnel disconnected."
                        .to_owned(),
                };
                st.last_error = Some(msg);
            }
            self.flush_pending_reports_locked(request_id);
        }
    }

    fn handle_login_locked(&self, request_id: u64, email: &str, password: &str) -> Snapshot {
        self.try_recover_storage_locked();

        let trimmed_email = email.trim();
        if trimmed_email.is_empty() || password.is_empty() {
            return self.fail_and_snapshot("Please enter both email and password.");
        }

        let op = match self.require_operator() {
            Ok(op) => op,
            Err(msg) => return self.fail_and_snapshot(msg),
        };

        let (device_id, prev_account, was_active) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
            };
            if st.state_load_failed {
                let msg = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read local Dingo state.".to_owned());
                return self.build_snapshot_with_error(&st, msg);
            }
            st.last_error = None;
            (
                st.persisted.device_id.clone(),
                st.persisted.account.clone(),
                st.last_host.state != TunnelState::Disconnected,
            )
        };

        let login_resp = match self
            .api
            .login(&op.api_url, trimmed_email, password, &device_id)
        {
            Ok(resp) => resp,
            Err(ApiError::Unauthorized(_)) => {
                return self.fail_and_snapshot("Invalid email or password.");
            }
            Err(err) => return self.fail_and_snapshot(err.user_message()),
        };

        let switching_account = prev_account.as_deref() != Some(login_resp.account.as_str());

        // Commit token, state, and new SessionEpoch atomically under the cross-process lock
        // (no network, IPC, or callbacks while locked) so a late 401/config from an older
        // extension cannot race between writing the new token and publishing the new epoch.
        let mut epoch_lock = match self.coordination.as_ref() {
            Some(coord) => match coord.lock_session_epoch() {
                Ok(lock) => Some(lock),
                Err(err) => return self.fail_and_snapshot(err),
            },
            None => None,
        };

        if let Err(err) = self.secret_store.set_token(&login_resp.token) {
            drop(epoch_lock);
            return self.fail_and_snapshot(format!("Failed to save credentials securely: {err}"));
        }
        if switching_account {
            let _ = self.secret_store.delete_config();
        }

        let loaded_hours = self
            .state_store
            .load_hours(&login_resp.account)
            .unwrap_or_default();
        let scope_fp = op.scope_fingerprint();

        {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
            };
            self.begin_auth_transition(&mut st);
            let now_ms = self.clock.now_ms();
            if switching_account {
                st.persisted.min_revision = 0;
                st.persisted.pending_reports.clear();
                st.cached_config = None;
                st.active_session = None;
                st.traffic_tracker = None;
                st.flow_tracker.clear();
                st.hourly_tracker.clear();
                st.last_sync_attempt_ms = None;
                st.last_report_flush_ms = None;
                st.expired_config_pending_disconnect = false;
            } else {
                st.active_session = None;
            }
            st.persisted.account = Some(login_resp.account.clone());
            st.persisted.reporting = true;
            if switching_account {
                st.persisted.diagnostics_opt_out = false;
            }
            st.persisted.diagnostics_auto = self.policy.allow_remote_diagnostics
                && self.policy.auto_enable_diagnostics_on_login
                && !st.persisted.diagnostics_opt_out;
            st.token = Some(login_resp.token.clone());
            st.token_load_failed = false;
            st.config_load_failed = false;
            st.diagnostics = st.persisted.diagnostics_auto;
            st.last_error = None;
            st.hourly_tracker.load_from(loaded_hours, now_ms);
            if let Err(err) = self.state_store.save(&st.persisted) {
                st.last_error = Some(err);
            }
            if let Some(lock) = epoch_lock.as_mut() {
                match lock.publish(&scope_fp, Some(&login_resp.account), true, false, now_ms) {
                    Ok(ep) => st.last_seen_epoch = ep.epoch,
                    Err(err) => {
                        if st.last_error.is_none() {
                            st.last_error = Some(err);
                        }
                    }
                }
            }
        }
        drop(epoch_lock);

        let ext_lease_active = self
            .coordination
            .as_ref()
            .is_some_and(|c| c.is_extension_ws_active(self.clock.now_ms(), WS_LEASE_TTL_MS));
        // On desktop, only switching accounts disconnects an active tunnel. On iOS, every login
        // publishes a new SessionEpoch that supersedes any running extension (including same-account
        // re-login), so disconnect the old tunnel before syncing/polling under the new epoch.
        let should_disconnect = (switching_account && was_active)
            || (self.coordination.is_some() && (was_active || ext_lease_active));
        if should_disconnect {
            if let Some(disc) = self.request_host(request_id, HostRequest::disconnect()) {
                let now_ms = self.clock.now_ms();
                let yielded = self.sync_ws_yield_state(disc.state, now_ms);
                if let Ok(mut st) = self.state.lock() {
                    self.observe_host_response(
                        &mut st,
                        disc,
                        now_ms,
                        ObserveOpts {
                            apply_flows: false,
                            baseline_only: true,
                        },
                        yielded,
                    );
                }
            } else if self.session_superseded() {
                if let Ok(mut st) = self.state.lock() {
                    self.finish_auth_transition(&mut st);
                }
                return self.stale_snapshot();
            } else {
                let now_ms = self.clock.now_ms();
                let _ = self.sync_ws_yield_state(TunnelState::Disconnected, now_ms);
                if let Ok(mut st) = self.state.lock() {
                    st.last_host = HostResponse::default();
                    st.last_host_observed_at = None;
                    st.has_observed_host = false;
                    st.active_session = None;
                    st.traffic_tracker = None;
                    st.flow_tracker.clear();
                }
            }
        }

        if matches!(
            self.perform_sync_locked(request_id, true),
            Err(SyncFailure::StaleSession)
        ) {
            if let Ok(mut st) = self.state.lock() {
                self.finish_auth_transition(&mut st);
            }
            return self.stale_snapshot();
        }

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;
        let (renewal_rev, renewal_exp) = self
            .state
            .lock()
            .ok()
            .and_then(|st| self.valid_renewal_deadline(&st, now_secs))
            .map_or((None, None), |(r, e)| (Some(r), Some(e)));
        let Some(host_resp) = self.request_host(
            request_id,
            // A desktop tunnel can outlive a re-login; replace the token its engine holds.
            HostRequest {
                resource_source: self.host_resource_source(),
                ..HostRequest::status_with_renewal(false, renewal_rev, renewal_exp)
            },
        ) else {
            if let Ok(mut st) = self.state.lock() {
                self.finish_auth_transition(&mut st);
            }
            return self.stale_snapshot();
        };
        let yielded = self.sync_ws_yield_state(host_resp.state, now_ms);
        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
        };
        self.observe_host_response(
            &mut st,
            host_resp,
            now_ms,
            ObserveOpts {
                apply_flows: true,
                baseline_only: true,
            },
            yielded,
        );
        self.finish_auth_transition(&mut st);
        self.build_snapshot(&st)
    }

    fn handle_connect_locked(&self, request_id: u64) -> Snapshot {
        self.try_recover_storage_locked();
        self.reconcile_external_shared_state_locked();

        let op = match self.require_operator() {
            Ok(op) => op,
            Err(msg) => return self.fail_and_snapshot(msg),
        };

        let (token_opt, device_id, valid_cached, had_expired_cache, storage_err) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
            };
            if st.state_load_failed || st.token_load_failed {
                let err = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read stored Dingo credentials.".to_owned());
                (None, String::new(), None, false, Some(err))
            } else {
                st.last_error = None;
                let now_secs = self.clock.now_secs();
                let had_expired = st
                    .cached_config
                    .as_ref()
                    .is_some_and(|cfg| cfg.expires_at <= now_secs);
                let valid = st.cached_config.as_ref().and_then(|cfg| {
                    revalidate_cached_config(
                        cfg,
                        &op.config_key,
                        &st.persisted.device_id,
                        now_secs,
                        st.persisted.min_revision,
                    )
                    .ok()
                    .map(|()| cfg.clone())
                });
                (
                    st.token.clone(),
                    st.persisted.device_id.clone(),
                    valid,
                    had_expired,
                    None,
                )
            }
        };

        if let Some(err) = storage_err {
            return self.fail_and_snapshot(err);
        }

        let Some(_token) = token_opt else {
            return self.fail_and_snapshot("Please sign in before connecting.");
        };

        let config_to_apply = match self.perform_sync_locked(request_id, true) {
            Ok(fresh) => fresh,
            Err(SyncFailure::StaleSession) => return self.stale_snapshot(),
            Err(SyncFailure::Revoked) => {
                return self.current_snapshot();
            }
            Err(SyncFailure::Network {
                message: net_msg, ..
            }) => {
                if let Some(cached) = valid_cached {
                    let now_secs = self.clock.now_secs();
                    let min_rev = self
                        .state
                        .lock()
                        .ok()
                        .map_or(0, |st| st.persisted.min_revision);
                    if revalidate_cached_config(
                        &cached,
                        &op.config_key,
                        &device_id,
                        now_secs,
                        min_rev,
                    )
                    .is_ok()
                    {
                        if let Ok(mut st) = self.state.lock() {
                            st.last_error = None;
                        }
                        cached
                    } else {
                        self.enforce_config_expiry_locked(request_id);
                        return self.fail_and_snapshot(format!(
                            "Cached configuration has expired and server is unreachable: {net_msg}"
                        ));
                    }
                } else {
                    if had_expired_cache {
                        self.enforce_config_expiry_locked(request_id);
                        return self.fail_and_snapshot(format!(
                            "Cached configuration has expired and server is unreachable: {net_msg}"
                        ));
                    }
                    return self.fail_and_snapshot(net_msg);
                }
            }
            Err(SyncFailure::Rejected { message: msg, .. }) => {
                self.enforce_config_expiry_locked(request_id);
                return self.fail_and_snapshot(msg);
            }
        };

        // On iOS App: proactively yield App WS ownership BEFORE starting the Tunnel Extension so
        // the App disconnects its `/v1/events` WebSocket before the Extension opens its own.
        if self.policy.yield_ws_to_extension {
            self.realtime_control.set_ws_yielded(true);
        }

        let diag_enabled = self.policy.allow_remote_diagnostics
            && self
                .state
                .lock()
                .ok()
                .is_some_and(|st| st.diagnostics || st.persisted.diagnostics_auto);
        let Some(host_resp) = self.request_host(
            request_id,
            HostRequest::connect(
                config_to_apply.yaml,
                config_to_apply.revision,
                diag_enabled,
                config_to_apply.expires_at,
            ),
        ) else {
            self.should_yield_ws_now();
            return self.stale_snapshot();
        };

        let now_ms = self.clock.now_ms();
        let yielded = self.sync_ws_yield_state(host_resp.state, now_ms);
        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
        };
        if self.policy.allow_remote_diagnostics
            && self.policy.auto_enable_diagnostics_on_login
            && st.persisted.diagnostics_auto
        {
            st.diagnostics = true;
        }
        let has_flows = !host_resp.flows.is_empty() || host_resp.active_tcp > 0;
        st.connect_attempt = Some(ConnectAttempt {
            generation: st.session_generation,
            revision: config_to_apply.revision,
            active_ms: now_ms,
            seen_connecting: false,
            interrupted: false,
        });
        self.observe_host_response(
            &mut st,
            host_resp,
            now_ms,
            ObserveOpts {
                apply_flows: has_flows,
                baseline_only: false,
            },
            yielded,
        );
        st.last_error = None;
        self.build_snapshot(&st)
    }

    fn handle_disconnect_locked(&self, request_id: u64) -> Snapshot {
        self.try_recover_storage_locked();
        let now_ms = self.clock.now_ms();

        // A final sample is optional. A late status reply must not cancel the user's
        // disconnect. request_host checks the session again before sending the command.
        let sample = self
            .request_host(request_id, HostRequest::status(false))
            .map(|status| {
                let yielded = self.sync_ws_yield_state(status.state, now_ms);
                (status, yielded)
            });
        if sample.is_none() && self.session_superseded() {
            return self.stale_snapshot();
        }
        if let Ok(mut st) = self.state.lock() {
            // Whatever the tunnel reports after the user cancels is not a configuration error.
            st.connect_attempt = None;
            st.last_error = None;
            if !st.persisted.diagnostics_auto {
                st.diagnostics = false;
            }
            st.expired_config_pending_disconnect = false;
            if let Some((status, yielded)) = sample {
                let baseline_only = !st.has_observed_host;
                self.observe_host_response(
                    &mut st,
                    status,
                    now_ms,
                    ObserveOpts {
                        apply_flows: true,
                        baseline_only,
                    },
                    yielded,
                );
                if !yielded {
                    self.finalize_active_session(&mut st, now_ms);
                }
            }
        }

        let Some(host_resp) = self.request_host(request_id, HostRequest::disconnect()) else {
            return self.stale_snapshot();
        };
        let after_ms = self.clock.now_ms();
        let post_yielded = self.sync_ws_yield_state(host_resp.state, after_ms);

        {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            self.observe_host_response(
                &mut st,
                host_resp,
                after_ms,
                ObserveOpts {
                    apply_flows: false,
                    baseline_only: false,
                },
                post_yielded,
            );
            st.last_error = None;
        }

        self.reconcile_external_shared_state_locked();
        self.flush_pending_reports_locked(request_id);
        self.current_snapshot()
    }

    fn handle_sync_locked(&self, request_id: u64, user_initiated: bool) -> Snapshot {
        self.try_recover_storage_locked();
        self.reconcile_external_shared_state_locked();

        if let Err(msg) = self.require_operator() {
            return self.fail_and_snapshot(msg);
        }
        {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
            };
            if st.state_load_failed || st.token_load_failed {
                let err = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read stored Dingo credentials.".to_owned());
                return self.build_snapshot_with_error(&st, err);
            }
            if st.token.is_none() {
                st.last_error = Some("Please sign in before syncing configuration.".to_owned());
                return self.build_snapshot(&st);
            }
            if user_initiated {
                st.last_error = None;
            }
        }

        if matches!(
            self.perform_sync_locked(request_id, user_initiated),
            Err(SyncFailure::StaleSession)
        ) {
            return self.stale_snapshot();
        }
        self.enforce_config_expiry_locked(request_id);
        self.flush_pending_reports_locked(request_id);
        self.current_snapshot()
    }

    fn handle_logout_locked(&self, request_id: u64) -> Snapshot {
        self.try_recover_storage_locked();
        let now_ms = self.clock.now_ms();
        let scope_fp = self.scope_fingerprint();

        // 1. Invalidate realtime session generation and publish signed-out session epoch FIRST so
        //    an active iOS Tunnel Extension immediately observes logout even before NE disconnect.
        let mut logout_epoch: Option<u64> = None;
        if let Some(coord) = self.coordination.as_ref() {
            let mut lock = match coord.lock_session_epoch() {
                Ok(lock) => lock,
                Err(err) => return self.fail_and_snapshot(err),
            };
            let current_shared = lock.read();
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            let superseded = current_shared
                .as_ref()
                .is_some_and(|ep| ep.scope_fingerprint != scope_fp || ep.epoch > st.last_seen_epoch);
            if superseded {
                drop(st);
                drop(lock);
                return self.stale_snapshot();
            }
            let ep = match lock.publish(&scope_fp, None, false, false, now_ms) {
                Ok(ep) => ep,
                Err(err) => {
                    st.last_error = Some(err);
                    return self.build_snapshot(&st);
                }
            };
            st.last_seen_epoch = ep.epoch;
            logout_epoch = Some(ep.epoch);
            self.begin_auth_transition(&mut st);
        } else if let Ok(mut st) = self.state.lock() {
            self.begin_auth_transition(&mut st);
        }

        // 2. Capture final traffic counters and disconnect tunnel (never hold coordination lock across IPC/network).
        let pre_status = self.request_host(request_id, HostRequest::status(false));
        let pre_yielded = pre_status
            .as_ref()
            .is_some_and(|status| self.sync_ws_yield_state(status.state, now_ms));
        let (token_opt, reporting_enabled) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            st.last_error = None;
            st.diagnostics = false;
            st.expired_config_pending_disconnect = false;
            if let Some(status) = pre_status {
                let baseline_only = !st.has_observed_host;
                self.observe_host_response(
                    &mut st,
                    status,
                    now_ms,
                    ObserveOpts {
                        apply_flows: true,
                        baseline_only,
                    },
                    pre_yielded,
                );
                if !pre_yielded {
                    self.finalize_active_session(&mut st, now_ms);
                }
            }
            (st.token.clone(), st.persisted.reporting)
        };

        let disconnect_resp = self.request_host(request_id, HostRequest::disconnect());
        if let Some(resp) = disconnect_resp.as_ref() {
            let after_ms = self.clock.now_ms();
            let _ = self.sync_ws_yield_state(resp.state, after_ms);
        }

        // Best-effort flush of opt-in report before revoking server token (do not turn an explicit
        // logout into a `revoked` epoch if the server already invalidated the token).
        if reporting_enabled && token_opt.is_some() && !self.session_superseded() {
            self.flush_pending_reports_inner(request_id, false);
        }

        // Best-effort server-side revocation (`POST /v1/logout`). Always wipe local/shared credentials.
        let mut logout_warning: Option<String> = None;
        if let (Some(op), Some(token)) = (self.operator.as_configured(), token_opt.as_deref()) {
            match self.api.logout(&op.api_url, token) {
                Ok(()) | Err(ApiError::Unauthorized(_)) => {}
                Err(err) => {
                    logout_warning = Some(format!(
                        "Signed out locally, but server revocation could not be confirmed: {}",
                        err.user_message()
                    ));
                }
            }
        }

        let mut epoch_lock = match self.coordination.as_ref() {
            Some(coord) => match coord.lock_session_epoch() {
                Ok(lock) => Some(lock),
                Err(err) => {
                    if let Ok(mut st) = self.state.lock() {
                        if let Some(resp) = disconnect_resp {
                            st.last_host = resp;
                            st.last_host_observed_at = Some(Instant::now());
                        }
                        st.last_error = Some(err);
                        self.finish_auth_transition(&mut st);
                        return self.build_snapshot(&st);
                    }
                    return Snapshot::error_snapshot(
                        self.operator.is_configured(),
                        "Dingo internal state lock failed.",
                    );
                }
            },
            None => None,
        };
        let current_shared = epoch_lock
            .as_ref()
            .and_then(crate::coordination::SessionEpochLock::read);
        let superseded_by_other_scope = current_shared
            .as_ref()
            .is_some_and(|ep| ep.scope_fingerprint != scope_fp);
        let superseded_by_newer_same_scope_login = current_shared
            .as_ref()
            .is_some_and(|ep| ep.scope_fingerprint == scope_fp && ep.signed_in);
        let already_signed_out_same_scope = current_shared.as_ref().is_some_and(|ep| {
            ep.scope_fingerprint == scope_fp
                && !ep.signed_in
                && logout_epoch.is_some_and(|le| ep.epoch >= le)
        });

        let mut republished_epoch: Option<u64> = None;
        if let Some(lock) = epoch_lock.as_mut()
            && !superseded_by_other_scope
            && !superseded_by_newer_same_scope_login
            && !already_signed_out_same_scope
        {
            match lock.publish(&scope_fp, None, false, false, self.clock.now_ms()) {
                Ok(ep) => republished_epoch = Some(ep.epoch),
                Err(err) => {
                    drop(epoch_lock);
                    if let Ok(mut st) = self.state.lock() {
                        if let Some(resp) = disconnect_resp {
                            st.last_host = resp;
                            st.last_host_observed_at = Some(Instant::now());
                        }
                        st.last_error = Some(err);
                        self.finish_auth_transition(&mut st);
                        return self.build_snapshot(&st);
                    }
                    return Snapshot::error_snapshot(
                        self.operator.is_configured(),
                        "Dingo internal state lock failed.",
                    );
                }
            }
        }

        if !superseded_by_newer_same_scope_login {
            let _ = self.secret_store.delete_token();
            let _ = self.secret_store.delete_config();
        }

        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(
                self.operator.is_configured(),
                "Dingo internal state lock failed.",
            );
        };
        st.token = None;
        st.cached_config = None;
        st.active_session = None;
        st.traffic_tracker = None;
        st.flow_tracker.clear();
        st.hourly_tracker.clear();
        st.diagnostics = false;
        st.token_load_failed = false;
        st.config_load_failed = false;
        st.expired_config_pending_disconnect = false;
        st.last_sync_attempt_ms = None;
        st.last_report_flush_ms = None;
        st.persisted.account = None;
        st.persisted.reporting = false;
        st.persisted.diagnostics_auto = false;
        st.persisted.diagnostics_opt_out = false;
        st.persisted.min_revision = 0;
        st.persisted.pending_reports.clear();
        if !st.state_load_failed && !superseded_by_newer_same_scope_login {
            let _ = self.state_store.save(&st.persisted);
        }
        if let Some(ep) = republished_epoch {
            st.last_seen_epoch = ep;
        } else if already_signed_out_same_scope
            && let Some(ep) = current_shared.as_ref()
        {
            st.last_seen_epoch = st.last_seen_epoch.max(ep.epoch);
        }

        st.last_host = disconnect_resp.unwrap_or_default();
        st.last_host_observed_at = Some(Instant::now());
        st.last_error = logout_warning;
        self.finish_auth_transition(&mut st);
        if superseded_by_other_scope || superseded_by_newer_same_scope_login {
            // The old service is retired, but its reply must not sign the new UI session out.
            drop(st);
            drop(epoch_lock);
            return self.stale_snapshot();
        }
        self.build_snapshot(&st)
    }

    fn handle_set_reporting_locked(&self, request_id: u64, enabled: bool) -> Snapshot {
        self.try_recover_storage_locked();
        let now_ms = self.clock.now_ms();
        let should_flush = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            if st.state_load_failed {
                let err = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read local Dingo state.".to_owned());
                return self.build_snapshot_with_error(&st, err);
            }
            if enabled {
                if let Err(msg) = self.require_operator() {
                    st.last_error = Some(msg);
                    return self.build_snapshot(&st);
                }
                if st.token_load_failed {
                    let err = st
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "Failed to read stored Dingo credentials.".to_owned());
                    return self.build_snapshot_with_error(&st, err);
                }
                if st.token.is_none() || st.persisted.account.is_none() {
                    st.last_error =
                        Some("Please sign in before enabling usage reporting.".to_owned());
                    return self.build_snapshot(&st);
                }
            }
            st.last_error = None;
            st.persisted.reporting = enabled;
            if !enabled {
                st.persisted.pending_reports.clear();
                st.active_session = None;
            } else if st.last_host.state == TunnelState::Connected {
                let rev = if st.last_host.revision > 0 {
                    st.last_host.revision
                } else {
                    st.cached_config.as_ref().map_or(0, |c| c.revision)
                };
                st.active_session = Some(ActiveSession {
                    connected_at: st.last_host.connected_at.unwrap_or(now_ms),
                    interval_started_at: now_ms,
                    reported_uploaded: st.last_host.uploaded,
                    reported_downloaded: st.last_host.downloaded,
                    observed_uploaded: st.last_host.uploaded,
                    observed_downloaded: st.last_host.downloaded,
                    revision: rev,
                });
            }

            if let Err(err) = self.state_store.save(&st.persisted) {
                st.last_error = Some(err);
            }
            enabled && st.token.is_some() && !st.persisted.pending_reports.is_empty()
        };

        if should_flush {
            self.flush_pending_reports_locked(request_id);
        }
        self.current_snapshot()
    }

    fn handle_set_diagnostics_locked(&self, request_id: u64, enabled: bool) -> Snapshot {
        self.try_recover_storage_locked();

        if enabled {
            if let Err(msg) = self.require_operator() {
                return self.fail_and_snapshot(msg);
            }
            let signed_in = self
                .state
                .lock()
                .ok()
                .is_some_and(|st| st.token.is_some() && !st.state_load_failed);
            if !signed_in {
                return self.fail_and_snapshot(
                    "Please sign in before enabling connection diagnostics.",
                );
            }
        }

        // Coordinate preference writes with extension revocation and server switches.
        let epoch_lock = match self.coordination.as_ref() {
            Some(coord) => match coord.lock_session_epoch() {
                Ok(lock) => Some(lock),
                Err(err) => return self.fail_and_snapshot(err),
            },
            None => None,
        };
        let effective_enabled = enabled && self.policy.allow_remote_diagnostics;

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;
        let (renewal_rev, renewal_exp) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            if let Some(lock) = epoch_lock.as_ref()
                && !self.epoch_lock_owns_session(lock, st.last_seen_epoch)
            {
                drop(st);
                drop(epoch_lock);
                return self.stale_snapshot();
            }
            // Mobile preferences survive restarts and are shared with the extension. Nothing
            // changes in memory or reaches the host until the choice has been stored.
            let mobile = self.policy.migrate_mobile_diagnostics;
            if mobile && st.state_load_failed {
                let err = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read local Dingo state.".to_owned());
                return self.build_snapshot_with_error(&st, err);
            }
            st.last_error = None;
            // Key on the account, not the token: an unreadable token must still keep an opt-out.
            if mobile && st.persisted.account.is_some() {
                // The extension may have advanced revision or reporting state since the app's
                // last observation. Only replace the two preference fields in shared storage.
                let candidate = if epoch_lock.is_some() {
                    self.state_store.load().and_then(|disk| {
                        if disk.account != st.persisted.account
                            || disk.device_id != st.persisted.device_id
                        {
                            return Err("Stale session. Tunnel control state changed.".to_owned());
                        }
                        Ok(disk)
                    })
                } else {
                    Ok(st.persisted.clone())
                };
                let saved = candidate.and_then(|mut candidate| {
                    candidate.diagnostics_auto = effective_enabled;
                    candidate.diagnostics_opt_out = !effective_enabled;
                    self.state_store.save(&candidate)
                });
                if let Err(err) = saved {
                    st.last_error = Some(err);
                    return self.build_snapshot(&st);
                }
                st.persisted.diagnostics_auto = effective_enabled;
                st.persisted.diagnostics_opt_out = !effective_enabled;
            } else if !effective_enabled && st.persisted.diagnostics_auto {
                st.persisted.diagnostics_auto = false;
                if !st.state_load_failed {
                    let _ = self.state_store.save(&st.persisted);
                }
            }
            st.diagnostics = effective_enabled;
            match self.valid_renewal_deadline(&st, now_secs) {
                Some((r, e)) => (Some(r), Some(e)),
                None => (None, None),
            }
        };

        drop(epoch_lock);
        let Some(mut host_resp) = self.request_host(
            request_id,
            HostRequest::status_with_renewal(effective_enabled, renewal_rev, renewal_exp),
        ) else {
            return self.stale_snapshot();
        };
        host_resp.connections.clear();
        let yielded = self.sync_ws_yield_state(host_resp.state, now_ms);

        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(
                self.operator.is_configured(),
                "Dingo internal state lock failed.",
            );
        };
        let baseline_only = !st.has_observed_host;
        self.observe_host_response(
            &mut st,
            host_resp,
            now_ms,
            ObserveOpts {
                apply_flows: true,
                baseline_only,
            },
            yielded,
        );
        self.build_snapshot(&st)
    }

    fn send_diagnostics_best_effort_locked(
        &self,
        request_id: u64,
        token: &str,
        connections: &[DiagnosticConnection],
    ) {
        if !self.policy.allow_remote_diagnostics {
            return;
        }
        let Some(op) = self.operator.as_configured() else {
            return;
        };
        let batches = build_diagnostic_batches(connections);
        for batch in batches {
            if self.should_yield_ws_now() || self.session_superseded() {
                return;
            }
            if batch.is_empty() {
                continue;
            }
            let expected_epoch = self.state.lock().ok().and_then(|st| {
                (st.diagnostics && st.token.as_deref() == Some(token)).then_some(st.last_seen_epoch)
            });
            let Some(expected_epoch) = expected_epoch else {
                return;
            };
            match self.api.post_diagnostics(&op.api_url, token, &batch) {
                Ok(()) => {}
                Err(ApiError::Unauthorized(_)) => {
                    let _ = self.handle_revocation_locked(
                        request_id,
                        Some(expected_epoch),
                        "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                    );
                    return;
                }
                Err(_) => {
                    return;
                }
            }
        }
    }

    fn perform_sync_locked(
        &self,
        request_id: u64,
        record_error: bool,
    ) -> Result<VerifiedConfig, SyncFailure> {
        let result = self.sync_config_locked(request_id, record_error);
        let event = match &result {
            Ok(_) => Some(LogEvent::ConfigApplied),
            Err(SyncFailure::Network { failure, .. } | SyncFailure::Rejected { failure, .. }) => {
                Some(LogEvent::ConfigFailed(*failure))
            }
            Err(SyncFailure::Revoked | SyncFailure::StaleSession) => None,
        };
        if let Some(event) = event
            && let Ok(st) = self.state.lock()
        {
            self.log_event(&st, event);
        }
        result
    }

    /// Buffer a structured fault for the signed-in session; see [`crate::runtime_log`].
    fn log_event(&self, st: &ServiceState, event: LogEvent) {
        if st.token.is_some() {
            self.runtime_log
                .record(st.session_generation, self.clock.now_ms(), event);
        }
    }

    pub(crate) fn realtime_log(&self, expected_gen: u64, event: LogEvent) {
        if let Ok(st) = self.state.lock()
            && st.session_generation == expected_gen
        {
            self.log_event(&st, event);
        }
    }

    /// Read the health the engine already recorded, at most once a minute, and warn about
    /// nodes and groups that are down. A local host read: it sends no traffic, and stays off
    /// the probe slot so it never makes an administrator's probe `busy`.
    pub(crate) fn realtime_log_node_health(&self, expected_gen: u64) {
        if !self.policy.allow_remote_diagnostics || self.probe_running.load(Ordering::Acquire) {
            return;
        }
        let Some(revision) = self.state.lock().ok().map(|st| Self::effective_revision(&st)) else {
            return;
        };
        if self.check_probe_target(expected_gen, revision).is_err() {
            return;
        }
        // Under the state lock: a superseded session must not reset the log of the new one.
        let Some(read) = self.state.lock().ok().and_then(|st| {
            (st.session_generation == expected_gen)
                .then(|| {
                    self.runtime_log
                        .health_due(expected_gen, self.clock.now_ms())
                })
                .flatten()
        }) else {
            return;
        };
        let request = ProbeRequest {
            id: "health-log".to_owned(),
            revision,
            kind: ProbeKind::Health,
            node: None,
        };
        let Some(result) = self
            .request_host(0, HostRequest::probe(request))
            .and_then(|reply| reply.probe_result)
        else {
            return;
        };
        // A logout or account switch from here on clears the log, which voids `read`.
        if self.check_probe_target(expected_gen, revision).is_ok() {
            self.runtime_log
                .record_health(read, revision, self.clock.now_ms(), result.results);
        }
    }

    pub(crate) fn realtime_set_log_debug(&self, expected_gen: u64, duration_ms: u64) {
        self.runtime_log
            .set_debug(expected_gen, self.clock.now_ms(), duration_ms);
    }

    pub(crate) fn realtime_take_logs(&self, expected_gen: u64) -> Vec<LogEntry> {
        self.runtime_log.take_batch(expected_gen)
    }

    pub(crate) fn realtime_restore_logs(&self, expected_gen: u64, batch: Vec<LogEntry>) {
        self.runtime_log.restore(expected_gen, batch);
    }

    fn sync_config_locked(
        &self,
        request_id: u64,
        record_error: bool,
    ) -> Result<VerifiedConfig, SyncFailure> {
        let op = match self.require_operator() {
            Ok(op) => op,
            Err(msg) => {
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Fetch, &msg),
                    message: msg,
                    attempted_revision: None,
                });
            }
        };

        let (
            token,
            device_id,
            effective_min_revision,
            prev_cached,
            is_connected,
            live_rev,
            diag_enabled,
            expected_epoch,
        ) = {
            let Ok(mut st) = self.state.lock() else {
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Fetch, "state lock"),
                    message: "Dingo internal state lock failed.".to_owned(),
                    attempted_revision: None,
                });
            };
            st.last_sync_attempt_ms = Some(self.clock.now_ms());
            if st.state_load_failed || st.token_load_failed {
                let msg = st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Failed to read stored Dingo credentials.".to_owned());
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Fetch, &msg),
                    message: msg,
                    attempted_revision: None,
                });
            }
            let Some(token) = st.token.clone() else {
                let msg = "Please sign in first.".to_owned();
                if record_error {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Fetch, &msg),
                    message: msg,
                    attempted_revision: None,
                });
            };
            let min_rev = st
                .persisted
                .min_revision
                .max(st.cached_config.as_ref().map_or(0, |c| c.revision))
                .max(st.last_host.revision);
            (
                token,
                st.persisted.device_id.clone(),
                min_rev,
                st.cached_config.clone(),
                st.last_host.state == TunnelState::Connected,
                st.last_host.revision,
                self.policy.allow_remote_diagnostics && st.diagnostics,
                st.last_seen_epoch,
            )
        };

        let result = self.api.get_config(&op.api_url, &token);
        if self.session_superseded() {
            return Err(SyncFailure::StaleSession);
        }
        let raw_config = match result {
            Ok(cfg) => cfg,
            Err(ApiError::Unauthorized(_)) => {
                if self.handle_revocation_locked(
                    request_id,
                    Some(expected_epoch),
                    "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                ) {
                    return Err(SyncFailure::Revoked);
                }
                return Err(SyncFailure::StaleSession);
            }
            Err(ApiError::Network(msg)) => {
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Network {
                    failure: ConfigFailure::fetch(&ApiError::Network(msg.clone())),
                    message: msg,
                });
            }
            Err(err) => {
                let msg = err.user_message();
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::fetch(&err),
                    message: msg,
                    attempted_revision: None,
                });
            }
        };

        let attempted_rev = (raw_config.revision > 0).then_some(raw_config.revision);
        let now_secs = self.clock.now_secs();
        let verified = match validate_config_response(
            raw_config,
            &op.config_key,
            &device_id,
            now_secs,
            effective_min_revision,
        ) {
            Ok(v) => v,
            Err(reason) => {
                if let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(reason.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Verify, &reason),
                    message: reason,
                    attempted_revision: attempted_rev,
                });
            }
        };

        let prev_revision = prev_cached.as_ref().map_or(0, |c| c.revision);
        let prev_expires_at = prev_cached.as_ref().map_or(0, |c| c.expires_at);
        let content_changed = verified.revision != prev_revision
            || prev_cached
                .as_ref()
                .is_none_or(|old| old.yaml != verified.yaml);
        let live_rev_differs = live_rev > 0 && live_rev != verified.revision;
        let need_reload = is_connected && (content_changed || live_rev_differs);

        if need_reload {
            let reload_resp = self
                .request_host(
                    request_id,
                    HostRequest::reload(
                        verified.yaml.clone(),
                        verified.revision,
                        diag_enabled,
                        verified.expires_at,
                    ),
                )
                .ok_or(SyncFailure::StaleSession)?;
            let now_ms = self.clock.now_ms();
            let yielded = self.sync_ws_yield_state(reload_resp.state, now_ms);
            let reload_ok = reload_resp.error.is_none()
                && reload_resp.state == TunnelState::Connected
                && (reload_resp.revision == 0 || reload_resp.revision == verified.revision);

            if !reload_ok {
                let host_has_error = reload_resp.error.is_some();
                let err_msg = reload_resp
                    .error
                    .clone()
                    .unwrap_or_else(|| "Configuration reload failed.".to_owned());
                if let Ok(mut st) = self.state.lock() {
                    let prev_state = st.last_host.state;
                    let has_flows = !reload_resp.flows.is_empty() || reload_resp.active_tcp > 0;
                    self.observe_host_response(
                        &mut st,
                        reload_resp,
                        now_ms,
                        ObserveOpts {
                            apply_flows: has_flows,
                            baseline_only: false,
                        },
                        yielded,
                    );
                    if prev_state == TunnelState::Connected
                        && matches!(
                            st.last_host.state,
                            TunnelState::Disconnected | TunnelState::Error
                        )
                        && !st.persisted.diagnostics_auto
                    {
                        st.diagnostics = false;
                    }
                    if st.last_host.state == TunnelState::Connected || !host_has_error {
                        st.last_error = Some(err_msg.clone());
                    }
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Apply, &err_msg),
                    message: err_msg,
                    attempted_revision: Some(verified.revision),
                });
            }

            let epoch_lock = self
                .coordination
                .as_ref()
                .map(|c| c.lock_session_epoch())
                .transpose()
                .map_err(|message| SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Store, &message),
                    message,
                    attempted_revision: Some(verified.revision),
                })?;
            if epoch_lock
                .as_ref()
                .is_some_and(|lock| !self.epoch_lock_owns_session(lock, expected_epoch))
            {
                return Err(SyncFailure::StaleSession);
            }

            if let Err(err) = self.secret_store.set_config(&verified) {
                if let Ok(mut st) = self.state.lock() {
                    let has_flows = !reload_resp.flows.is_empty() || reload_resp.active_tcp > 0;
                    self.observe_host_response(
                        &mut st,
                        reload_resp,
                        now_ms,
                        ObserveOpts {
                            apply_flows: has_flows,
                            baseline_only: false,
                        },
                        yielded,
                    );
                    st.last_error = Some(err.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Store, &err),
                    message: err,
                    attempted_revision: Some(verified.revision),
                });
            }

            if let Ok(mut st) = self.state.lock() {
                st.persisted.min_revision = st.persisted.min_revision.max(verified.revision);
                st.cached_config = Some(verified.clone());
                st.config_load_failed = false;
                st.expired_config_pending_disconnect = false;
                st.last_error = None;
                let _ = self.state_store.save(&st.persisted);
                let has_flows = !reload_resp.flows.is_empty() || reload_resp.active_tcp > 0;
                self.observe_host_response(
                    &mut st,
                    reload_resp,
                    now_ms,
                    ObserveOpts {
                        apply_flows: has_flows,
                        baseline_only: false,
                    },
                    yielded,
                );
            }
            drop(epoch_lock);

            return Ok(verified);
        }

        {
            let epoch_lock = self
                .coordination
                .as_ref()
                .map(|c| c.lock_session_epoch())
                .transpose()
                .map_err(|message| SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Store, &message),
                    message,
                    attempted_revision: Some(verified.revision),
                })?;
            if epoch_lock
                .as_ref()
                .is_some_and(|lock| !self.epoch_lock_owns_session(lock, expected_epoch))
            {
                return Err(SyncFailure::StaleSession);
            }

            if let Err(err) = self.secret_store.set_config(&verified) {
                if let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(err.clone());
                }
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Store, &err),
                    message: err,
                    attempted_revision: Some(verified.revision),
                });
            }

            let Ok(mut st) = self.state.lock() else {
                return Err(SyncFailure::Rejected {
                    failure: ConfigFailure::classify(ConfigStage::Store, "state lock"),
                    message: "Dingo internal state lock failed.".to_owned(),
                    attempted_revision: Some(verified.revision),
                });
            };
            st.persisted.min_revision = st.persisted.min_revision.max(verified.revision);
            st.cached_config = Some(verified.clone());
            st.config_load_failed = false;
            st.expired_config_pending_disconnect = false;
            st.last_error = None;
            let _ = self.state_store.save(&st.persisted);
            if verified.revision != prev_revision && !st.auth_transition {
                self.realtime_control.notify_state_changed();
            }
        }

        if is_connected && verified.expires_at > prev_expires_at {
            let mut renew_resp = self
                .request_host(
                    request_id,
                    HostRequest::status_with_renewal(
                        diag_enabled,
                        Some(verified.revision),
                        Some(verified.expires_at),
                    ),
                )
                .ok_or(SyncFailure::StaleSession)?;
            let batch = if diag_enabled {
                std::mem::take(&mut renew_resp.connections)
            } else {
                renew_resp.connections.clear();
                Vec::new()
            };
            let now_ms = self.clock.now_ms();
            let yielded = self.sync_ws_yield_state(renew_resp.state, now_ms);
            let send_diag = if let Ok(mut st) = self.state.lock() {
                let prev_state = st.last_host.state;
                let baseline_only = !st.has_observed_host;
                self.observe_host_response(
                    &mut st,
                    renew_resp,
                    now_ms,
                    ObserveOpts {
                        apply_flows: true,
                        baseline_only,
                    },
                    yielded,
                );
                if prev_state == TunnelState::Connected
                    && matches!(
                        st.last_host.state,
                        TunnelState::Disconnected | TunnelState::Error
                    )
                    && !st.persisted.diagnostics_auto
                {
                    st.diagnostics = false;
                }
                !yielded
                    && self.policy.allow_remote_diagnostics
                    && st.diagnostics
                    && st.last_host.state == TunnelState::Connected
                    && !batch.is_empty()
            } else {
                false
            };
            if send_diag {
                self.send_diagnostics_best_effort_locked(request_id, &token, &batch);
            }
        }

        Ok(verified)
    }

    fn handle_revocation_locked(
        &self,
        request_id: u64,
        expected_epoch: Option<u64>,
        reason: &str,
    ) -> bool {
        if self.session_superseded() {
            self.reconcile_external_shared_state_locked();
            return false;
        }
        let expected = if let Ok(mut st) = self.state.lock() {
            let expected = expected_epoch.unwrap_or(st.last_seen_epoch);
            self.begin_auth_transition(&mut st);
            expected
        } else {
            expected_epoch.unwrap_or(0)
        };
        let disconnect_resp = self
            .request_host(request_id, HostRequest::disconnect())
            .unwrap_or_default();
        let after_ms = self.clock.now_ms();
        let _ = self.sync_ws_yield_state(disconnect_resp.state, after_ms);

        let mut epoch_lock = match self.coordination.as_ref() {
            Some(coord) => match coord.lock_session_epoch() {
                Ok(lock) => Some(lock),
                Err(_) => {
                    if let Ok(mut st) = self.state.lock()
                        && st.auth_transition
                    {
                        self.finish_auth_transition(&mut st);
                    }
                    return false;
                }
            },
            None => None,
        };
        if epoch_lock
            .as_ref()
            .is_some_and(|lock| !self.epoch_lock_owns_session(lock, expected))
        {
            drop(epoch_lock);
            self.reconcile_external_shared_state_locked();
            if let Ok(mut st) = self.state.lock()
                && st.auth_transition
            {
                self.finish_auth_transition(&mut st);
            }
            return false;
        }

        let scope_fp = self.scope_fingerprint();
        let published_epoch = if let Some(lock) = epoch_lock.as_mut() {
            match lock.publish(&scope_fp, None, false, true, self.clock.now_ms()) {
                Ok(ep) => Some(ep.epoch),
                Err(_) => {
                    drop(epoch_lock);
                    if let Ok(mut st) = self.state.lock()
                        && st.auth_transition
                    {
                        self.finish_auth_transition(&mut st);
                    }
                    return false;
                }
            }
        } else {
            None
        };

        let _ = self.secret_store.delete_token();
        let _ = self.secret_store.delete_config();

        if let Ok(mut st) = self.state.lock() {
            st.token = None;
            st.cached_config = None;
            st.active_session = None;
            st.traffic_tracker = None;
            st.flow_tracker.clear();
            st.hourly_tracker.clear();
            st.diagnostics = false;
            st.token_load_failed = false;
            st.config_load_failed = false;
            st.expired_config_pending_disconnect = false;
            st.last_sync_attempt_ms = None;
            st.last_report_flush_ms = None;
            st.persisted.account = None;
            st.persisted.reporting = false;
            st.persisted.diagnostics_auto = false;
            st.persisted.diagnostics_opt_out = false;
            st.persisted.min_revision = 0;
            st.persisted.pending_reports.clear();
            if !st.state_load_failed {
                let _ = self.state_store.save(&st.persisted);
            }
            if let Some(ep) = published_epoch {
                st.last_seen_epoch = ep;
            }

            st.last_host = disconnect_resp;
            st.last_host_observed_at = Some(Instant::now());
            st.last_error = Some(reason.to_owned());
            self.finish_auth_transition(&mut st);
        }
        true
    }

    fn observe_host_response(
        &self,
        st: &mut ServiceState,
        mut resp: HostResponse,
        now_ms: u64,
        opts: ObserveOpts,
        extension_owns_telemetry: bool,
    ) {
        let prev_state = st.last_host.state;
        let prev_rev = Self::effective_revision(st);
        let prev_active_nonzero = prev_state == TunnelState::Connected
            && if self.policy.allow_local_flows {
                st.flow_tracker.active_tcp()
            } else {
                st.last_host.active_tcp
            } > 0;
        resp.connections.clear();
        let incoming_flows = std::mem::take(&mut resp.flows);
        let incoming_active_tcp = resp.active_tcp;
        let incoming_partial = resp.partial;

        st.last_host = resp.clone();
        // Publish the yield flag with `last_host` under the state lock, so a worker that derived
        // it from the previous state cannot have the last word.
        self.sync_ws_yield_state(st.last_host.state, now_ms);
        st.has_observed_host = true;
        st.last_host_observed_at = Some(Instant::now());

        let authenticated =
            st.persisted.account.is_some() && st.token.is_some() && !st.state_load_failed;

        if !authenticated {
            st.active_session = None;
            st.traffic_tracker = None;
            st.flow_tracker.clear();
            return;
        }

        self.observe_connect_outcome(st, &resp, now_ms);
        if resp.state != prev_state && !st.auth_transition {
            self.log_event(st, LogEvent::TunnelState(resp.state));
        }

        // 1. Update local-only on-device flow history (bounded in memory, never written to disk).
        //    Preserved on desktop and iOS App (`allow_local_flows: true`) for foreground local UI
        //    visibility, while skipped in iOS Tunnel Extension aggregate-only mode
        //    (`allow_local_flows: false`). Remote transmission of per-connection rows remains
        //    independently gated by `policy.allow_remote_diagnostics` and
        //    `policy.allow_live_watch_flows`.
        if self.policy.allow_local_flows {
            match resp.state {
                TunnelState::Connected => {
                    st.flow_tracker.observe_connected_session(resp.connected_at);
                    if opts.apply_flows {
                        st.flow_tracker.ingest_connected(
                            incoming_active_tcp,
                            &incoming_flows,
                            incoming_partial,
                            now_ms,
                        );
                    }
                }
                TunnelState::Disconnected => {
                    st.flow_tracker.observe_disconnected(now_ms);
                }
                TunnelState::Error => {}
                TunnelState::Disconnecting => {
                    if opts.apply_flows
                        && !incoming_flows.is_empty()
                        && !st.flow_tracker.is_session_ended()
                    {
                        st.flow_tracker.observe_connected_session(resp.connected_at);
                        st.flow_tracker.ingest_connected(
                            incoming_active_tcp,
                            &incoming_flows,
                            incoming_partial,
                            now_ms,
                        );
                    }
                }
                TunnelState::Connecting => {}
            }
        } else {
            st.flow_tracker.clear();
        }

        let new_state = st.last_host.state;
        let new_rev = Self::effective_revision(st);
        let new_active_nonzero = new_state == TunnelState::Connected
            && if self.policy.allow_local_flows {
                st.flow_tracker.active_tcp()
            } else {
                st.last_host.active_tcp
            } > 0;
        if !st.auth_transition
            && (new_state != prev_state
                || new_rev != prev_rev
                || new_active_nonzero != prev_active_nonzero)
        {
            self.realtime_control.notify_state_changed();
        }

        // When the iOS Tunnel Extension actively owns the tunnel session, the Extension itself
        // records aggregate hourly totals and interval traffic reports to prevent double-counting.
        if extension_owns_telemetry {
            st.active_session = None;
            st.traffic_tracker = None;
            return;
        }

        // 2. Update persisted 35-day aggregate hourly totals from actual byte deltas.
        match resp.state {
            TunnelState::Connected | TunnelState::Disconnecting => {
                let conn_at = resp.connected_at.unwrap_or(now_ms);
                let (delta_up, delta_down) = TrafficDeltaTracker::observe(
                    &mut st.traffic_tracker,
                    conn_at,
                    resp.uploaded,
                    resp.downloaded,
                    opts.baseline_only,
                );
                if st.hourly_tracker.add_delta(now_ms, delta_up, delta_down)
                    && let Some(acct) = st.persisted.account.as_deref()
                {
                    let hours = st.hourly_tracker.snapshot(now_ms);
                    let _ = self.state_store.save_hours(acct, &hours);
                }
            }
            TunnelState::Disconnected | TunnelState::Error => {
                st.traffic_tracker = None;
            }
            TunnelState::Connecting => {}
        }

        // 3. Maintain server aggregate reporting interval deltas when reporting is enabled.
        if !st.persisted.reporting {
            st.active_session = None;
            return;
        }

        let revision = if resp.revision > 0 {
            resp.revision
        } else {
            st.cached_config.as_ref().map_or(0, |c| c.revision)
        };

        match resp.state {
            TunnelState::Connected => {
                let conn_at = resp.connected_at.unwrap_or(now_ms);
                let session_reset = st.active_session.as_ref().is_none_or(|s| {
                    s.connected_at != conn_at
                        || resp.uploaded < s.observed_uploaded
                        || resp.downloaded < s.observed_downloaded
                });

                if session_reset {
                    self.finalize_active_session(st, now_ms);

                    let (base_up, base_down, interval_start) =
                        if !opts.baseline_only && prev_state != TunnelState::Connected {
                            (0, 0, conn_at.min(now_ms))
                        } else {
                            (resp.uploaded, resp.downloaded, now_ms)
                        };

                    st.active_session = Some(ActiveSession {
                        connected_at: conn_at,
                        interval_started_at: interval_start,
                        reported_uploaded: base_up,
                        reported_downloaded: base_down,
                        observed_uploaded: resp.uploaded,
                        observed_downloaded: resp.downloaded,
                        revision,
                    });
                }

                if let Some(session) = st.active_session.as_mut() {
                    if revision > 0 {
                        session.revision = revision;
                    }
                    session.observed_uploaded = resp.uploaded;
                    session.observed_downloaded = resp.downloaded;

                    let delta_up = session
                        .observed_uploaded
                        .saturating_sub(session.reported_uploaded);
                    let delta_down = session
                        .observed_downloaded
                        .saturating_sub(session.reported_downloaded);
                    let elapsed = now_ms.saturating_sub(session.interval_started_at);

                    if elapsed >= REPORT_INTERVAL_MS && (delta_up > 0 || delta_down > 0) {
                        let report = TrafficReport {
                            id: Uuid::new_v4().to_string(),
                            revision: session.revision,
                            started_at: session.interval_started_at,
                            ended_at: now_ms.max(session.interval_started_at),
                            uploaded: delta_up,
                            downloaded: delta_down,
                        };
                        session.interval_started_at = now_ms;
                        session.reported_uploaded = session.observed_uploaded;
                        session.reported_downloaded = session.observed_downloaded;
                        Self::enqueue_report(&mut st.persisted, report);
                        let _ = self.state_store.save(&st.persisted);
                    }
                }
            }
            TunnelState::Disconnected | TunnelState::Error => {
                if st.active_session.is_some() {
                    self.finalize_active_session(st, now_ms);
                }
            }
            TunnelState::Connecting | TunnelState::Disconnecting => {}
        }
    }

    /// Attributes an engine rejection, immediate or seen by a later status poll, to the
    /// revision this process asked the host to connect with.
    fn observe_connect_outcome(&self, st: &mut ServiceState, resp: &HostResponse, now_ms: u64) {
        if resp.state == TunnelState::Connected
            && st
                .engine_failure
                .is_some_and(|f| resp.revision == 0 || resp.revision == f.revision)
        {
            st.engine_failure = None;
        }

        let Some(mut attempt) = st.connect_attempt else {
            return;
        };
        if attempt.generation != st.session_generation
            || now_ms.saturating_sub(attempt.active_ms) > CONNECT_ATTEMPT_TTL_MS
            || resp.state == TunnelState::Connected
            || resp.error_kind == Some(ControlErrorKind::Cancelled)
        {
            st.connect_attempt = None;
            return;
        }
        let same_revision = resp.revision == 0 || resp.revision == attempt.revision;
        if resp.state == TunnelState::Connecting && same_revision {
            // Sequential downloads can keep one start going for longer than the TTL.
            attempt.active_ms = now_ms;
            attempt.seen_connecting = true;
            st.connect_attempt = (!attempt.interrupted).then_some(attempt);
            return;
        }
        let failure = (same_revision
            && matches!(resp.state, TunnelState::Error | TunnelState::Disconnected))
        .then(|| resp.error.as_deref().and_then(ConfigFailure::engine_start))
        .flatten();
        let Some(failure) = failure else {
            attempt.interrupted = attempt.seen_connecting;
            st.connect_attempt = Some(attempt);
            return;
        };
        st.connect_attempt = None;
        self.log_event(st, LogEvent::TunnelStartFailed(failure));
        st.engine_failure = Some(EngineFailure {
            generation: attempt.generation,
            revision: attempt.revision,
            failure,
        });
        self.realtime_control.notify_state_changed();
    }

    /// The engine failure that still describes this session's current configuration.
    fn current_engine_failure(st: &ServiceState) -> Option<EngineFailure> {
        st.engine_failure.filter(|f| {
            f.generation == st.session_generation
                && st
                    .cached_config
                    .as_ref()
                    .is_some_and(|c| c.revision == f.revision)
        })
    }

    pub(crate) fn realtime_engine_failure(
        &self,
        expected_gen: u64,
    ) -> Option<(u64, ConfigFailure)> {
        let st = self.state.lock().ok()?;
        if st.session_generation != expected_gen || st.auth_transition || st.token.is_none() {
            return None;
        }
        Self::current_engine_failure(&st).map(|f| (f.revision, f.failure))
    }

    fn finalize_active_session(&self, st: &mut ServiceState, now_ms: u64) {
        let Some(session) = st.active_session.take() else {
            return;
        };
        if !st.persisted.reporting || st.token.is_none() || st.state_load_failed {
            return;
        }
        let delta_up = session
            .observed_uploaded
            .saturating_sub(session.reported_uploaded);
        let delta_down = session
            .observed_downloaded
            .saturating_sub(session.reported_downloaded);
        if delta_up == 0 && delta_down == 0 {
            return;
        }
        let report = TrafficReport {
            id: Uuid::new_v4().to_string(),
            revision: session.revision,
            started_at: session.interval_started_at,
            ended_at: now_ms.max(session.interval_started_at),
            uploaded: delta_up,
            downloaded: delta_down,
        };
        Self::enqueue_report(&mut st.persisted, report);
        let _ = self.state_store.save(&st.persisted);
    }

    fn enqueue_report(persisted: &mut PersistedState, report: TrafficReport) {
        persisted.pending_reports.push(report);
        if persisted.pending_reports.len() > MAX_PENDING_REPORTS {
            let excess = persisted.pending_reports.len() - MAX_PENDING_REPORTS;
            persisted.pending_reports.drain(0..excess);
        }
    }

    /// Flush queued opt-in aggregate traffic reports to `POST /v1/reports` in FIFO order.
    pub fn flush_pending_reports(&self) {
        let Ok(_guard) = self.op_lock.lock() else {
            return;
        };
        self.flush_pending_reports_locked(0);
    }

    fn flush_pending_reports_locked(&self, request_id: u64) {
        self.flush_pending_reports_inner(request_id, true);
    }

    fn flush_pending_reports_inner(&self, request_id: u64, allow_revoke: bool) {
        let Some(op) = self.operator.as_configured() else {
            return;
        };

        let (token, reports, expected_epoch) = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            if !st.persisted.reporting || st.state_load_failed {
                return;
            }
            let Some(token) = st.token.clone() else {
                return;
            };
            if st.persisted.pending_reports.is_empty() {
                return;
            }
            st.last_report_flush_ms = Some(self.clock.now_ms());
            (
                token,
                st.persisted.pending_reports.clone(),
                st.last_seen_epoch,
            )
        };

        let mut sent_ids: Vec<String> = Vec::new();
        let mut revoked = false;

        for report in &reports {
            match self.api.post_report(&op.api_url, &token, report) {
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
                Err(_) => {
                    break;
                }
            }
        }

        if self.session_superseded() {
            self.reconcile_external_shared_state_locked();
            return;
        }
        if revoked {
            if allow_revoke {
                let _ = self.handle_revocation_locked(
                    request_id,
                    Some(expected_epoch),
                    "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                );
            }
            return;
        }

        if !sent_ids.is_empty() {
            let epoch_lock = match self.coordination.as_ref() {
                Some(coord) => match coord.lock_session_epoch() {
                    Ok(lock) => Some(lock),
                    Err(_) => return,
                },
                None => None,
            };
            if epoch_lock
                .as_ref()
                .is_some_and(|lock| !self.epoch_lock_owns_session(lock, expected_epoch))
            {
                drop(epoch_lock);
                self.reconcile_external_shared_state_locked();
                return;
            }
            if let Ok(mut st) = self.state.lock() {
                st.persisted
                    .pending_reports
                    .retain(|r| !sent_ids.contains(&r.id));
                if st.persisted.pending_reports.is_empty() {
                    st.last_report_flush_ms = None;
                }
                let _ = self.state_store.save(&st.persisted);
            }
        }
    }

    fn build_snapshot_with_error(&self, st: &ServiceState, msg: String) -> Snapshot {
        let mut snap = self.build_snapshot(st);
        snap.error_kind = Some(crate::types::classify_control_error(&msg));
        snap.error = Some(msg);
        snap
    }

    fn fail_and_snapshot(&self, message: impl Into<String>) -> Snapshot {
        let msg = message.into();
        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(self.operator.is_configured(), msg);
        };
        st.last_error = Some(msg);
        self.build_snapshot(&st)
    }

    // -----------------------------------------------------------------------
    // Internal realtime WebSocket bridge helpers (called by `service::realtime`)
    // -----------------------------------------------------------------------

    pub(crate) fn realtime_credentials(&self) -> Option<RealtimeCredentials> {
        let op = self.operator.as_configured()?;
        let st = self.state.lock().ok()?;
        if st.auth_transition
            || st.state_load_failed
            || st.token_load_failed
            || st.persisted.account.is_none()
        {
            return None;
        }
        if self.policy.yield_ws_to_extension {
            if matches!(
                st.last_host.state,
                TunnelState::Connecting | TunnelState::Connected | TunnelState::Disconnecting
            ) {
                self.realtime_control.set_ws_yielded(true);
                return None;
            }
            if self
                .coordination
                .as_ref()
                .is_some_and(|c| c.is_extension_ws_active(self.clock.now_ms(), WS_LEASE_TTL_MS))
            {
                self.realtime_control.set_ws_yielded(true);
                return None;
            }
        }
        let token = st.token.clone()?;
        Some(RealtimeCredentials {
            api_url: op.api_url.clone(),
            token,
            generation: st.session_generation,
        })
    }

    pub(crate) fn realtime_heartbeat_event(
        &self,
        expected_gen: u64,
        device_info: Option<DeviceInfo>,
    ) -> Option<ClientEvent> {
        let st = self.state.lock().ok()?;
        if st.session_generation != expected_gen
            || st.auth_transition
            || st.state_load_failed
            || st.token.is_none()
            || st.persisted.account.is_none()
        {
            return None;
        }
        let state = st.last_host.state;
        let mut revision = Self::effective_revision(&st);
        // The server takes a heartbeat at the failed revision as proof that it was applied.
        if state != TunnelState::Connected
            && Self::current_engine_failure(&st).is_some_and(|f| revision >= f.revision)
        {
            revision = 0;
        }
        let active_tcp = if state == TunnelState::Connected {
            if self.policy.allow_local_flows {
                st.flow_tracker.active_tcp()
            } else {
                st.last_host.active_tcp
            }
        } else {
            0
        };
        Some(ClientEvent::Heartbeat {
            capabilities: if self.policy.allow_remote_diagnostics {
                PROBE_CAPABILITIES
            } else {
                &[]
            },
            revision,
            state,
            uploaded: st.last_host.uploaded,
            downloaded: st.last_host.downloaded,
            active_tcp,
            device_info,
            logs: true,
        })
    }

    /// Run one admin-requested probe on the host, without holding `op_lock`. The session and the
    /// applied revision are checked before and after, so a result never crosses either.
    pub(crate) fn run_realtime_probe(
        &self,
        expected_gen: u64,
        request: ProbeRequest,
    ) -> Result<Vec<ProbeRow>, &'static str> {
        if !self.policy.allow_remote_diagnostics {
            return Err("unsupported");
        }
        if self.probe_running.swap(true, Ordering::AcqRel) {
            return Err("busy");
        }
        let _slot = ProbeSlot(&self.probe_running);
        self.check_probe_target(expected_gen, request.revision)?;
        let (id, revision) = (request.id.clone(), request.revision);
        let reply = self
            .request_host(0, HostRequest::probe(request))
            .ok_or("failed")?;
        self.check_probe_target(expected_gen, revision)?;
        if let Some(error) = reply.error.as_deref() {
            return Err(probe_error(error));
        }
        match reply.probe_result {
            Some(result) if result.id == id => Ok(result.results),
            // A host that ignores the action answers with a plain status.
            None => Err("unsupported"),
            Some(_) => Err("failed"),
        }
    }

    fn check_probe_target(&self, expected_gen: u64, revision: u64) -> Result<(), &'static str> {
        if self.session_superseded() || !self.realtime_control.is_session_current(expected_gen) {
            return Err("failed");
        }
        let st = self.state.lock().map_err(|_| "failed")?;
        if st.session_generation != expected_gen || st.auth_transition || st.token.is_none() {
            Err("failed")
        } else if st.last_host.state != TunnelState::Connected {
            Err("inactive")
        } else if Self::effective_revision(&st) != revision {
            Err("revision")
        } else {
            Ok(())
        }
    }

    pub(crate) fn allows_live_watch_flows(&self) -> bool {
        self.policy.allow_live_watch_flows
    }

    pub(crate) fn yields_ws_to_extension(&self) -> bool {
        self.policy.yield_ws_to_extension
    }

    pub(crate) fn should_yield_ws_now(&self) -> bool {
        if !self.policy.yield_ws_to_extension {
            return false;
        }
        // Keep the lock until the flag is written: the read and the write must not straddle a
        // newer host observation.
        let st = self.state.lock().ok();
        let tunnel_state = st
            .as_ref()
            .map_or(TunnelState::Disconnected, |st| st.last_host.state);
        self.sync_ws_yield_state(tunnel_state, self.clock.now_ms())
    }

    pub(crate) fn realtime_active_flows(&self, expected_gen: u64) -> Option<(Vec<FlowRow>, bool)> {
        if !self.policy.allow_live_watch_flows
            || self.should_yield_ws_now()
            || self.session_superseded()
        {
            return None;
        }
        let st = self.state.lock().ok()?;
        if st.session_generation != expected_gen
            || st.auth_transition
            || st.state_load_failed
            || st.token.is_none()
            || st.persisted.account.is_none()
        {
            return None;
        }
        if st.last_host.state == TunnelState::Connected {
            Some((
                st.flow_tracker.active_flows(),
                st.flow_tracker.is_active_partial(),
            ))
        } else {
            Some((Vec::new(), false))
        }
    }

    pub(crate) fn realtime_host_stale(&self, expected_gen: u64, max_age: Duration) -> bool {
        let Ok(st) = self.state.lock() else {
            return false;
        };
        if st.session_generation != expected_gen
            || st.auth_transition
            || st.state_load_failed
            || st.token.is_none()
            || st.persisted.account.is_none()
        {
            return false;
        }
        st.last_host_observed_at
            .is_none_or(|t| t.elapsed() >= max_age)
    }

    pub(crate) fn realtime_needs_reconcile(&self, expected_gen: u64) -> bool {
        let Ok(st) = self.state.lock() else {
            return false;
        };
        if st.session_generation != expected_gen
            || st.auth_transition
            || st.state_load_failed
            || st.token.is_none()
            || st.persisted.account.is_none()
        {
            return false;
        }
        st.last_sync_attempt_ms.is_none()
            || st.cached_config.is_none()
            || (st.last_host.state == TunnelState::Connected
                && st.last_host.revision > 0
                && st
                    .cached_config
                    .as_ref()
                    .is_some_and(|c| c.revision != st.last_host.revision))
    }

    pub(crate) fn refresh_realtime_host_state(&self, expected_gen: u64) {
        if !self.realtime_control.is_session_current(expected_gen) {
            return;
        }
        let Ok(_guard) = self.op_lock.try_lock() else {
            return;
        };
        let valid = self.state.lock().ok().is_some_and(|st| {
            st.session_generation == expected_gen
                && !st.auth_transition
                && !st.state_load_failed
                && st.token.is_some()
                && st.persisted.account.is_some()
        });
        if !valid {
            return;
        }
        let _ = self.handle_status_locked(0);
    }

    pub(crate) fn handle_realtime_session_revoked(&self, expected_gen: u64) {
        let Ok(_guard) = self.op_lock.lock() else {
            return;
        };
        let expected_epoch = self.state.lock().ok().and_then(|st| {
            (st.session_generation == expected_gen && !st.auth_transition && st.token.is_some())
                .then_some(st.last_seen_epoch)
        });
        let Some(expected_epoch) = expected_epoch else {
            return;
        };
        let _ = self.handle_revocation_locked(
            0,
            Some(expected_epoch),
            "Session expired or was revoked. Tunnel disconnected; please sign in again.",
        );
    }

    pub(crate) fn handle_realtime_config_sync(
        &self,
        expected_gen: u64,
        pushed_revision: Option<u64>,
    ) -> ConfigSyncOutcome {
        let Ok(_guard) = self.op_lock.lock() else {
            return ConfigSyncOutcome::StaleSession;
        };
        let (prev_rev, prev_cached_rev, prev_yaml_sha) = {
            let Ok(st) = self.state.lock() else {
                return ConfigSyncOutcome::StaleSession;
            };
            if st.session_generation != expected_gen
                || st.auth_transition
                || st.state_load_failed
                || st.token.is_none()
                || st.persisted.account.is_none()
            {
                return ConfigSyncOutcome::StaleSession;
            }
            (
                Self::effective_revision(&st),
                st.cached_config.as_ref().map_or(0, |c| c.revision),
                st.cached_config
                    .as_ref()
                    .map(|c| sha256(c.yaml.as_bytes())),
            )
        };

        let sync_res = self.perform_sync_locked(0, false);
        if !matches!(sync_res, Err(SyncFailure::StaleSession)) {
            self.enforce_config_expiry_locked(0);
        }

        match sync_res {
            Ok(verified) => {
                let (state_now, live_rev_now, engine_rejected) = {
                    let Ok(st) = self.state.lock() else {
                        return ConfigSyncOutcome::StaleSession;
                    };
                    if st.session_generation != expected_gen
                        || st.auth_transition
                        || st.token.is_none()
                        || st.persisted.account.is_none()
                    {
                        return ConfigSyncOutcome::StaleSession;
                    }
                    let engine_rejected = st.last_host.state != TunnelState::Connected
                        && Self::current_engine_failure(&st)
                            .is_some_and(|f| f.revision == verified.revision);
                    (st.last_host.state, st.last_host.revision, engine_rejected)
                };
                // Storing the same revision again must not report it as applied.
                if engine_rejected && pushed_revision.is_none_or(|t| verified.revision >= t) {
                    return ConfigSyncOutcome::PendingApply;
                }

                if let Some(target) = pushed_revision {
                    if target > 0 && verified.revision < target {
                        return ConfigSyncOutcome::Failed {
                            revision: target,
                            failure: ConfigFailure {
                                resource: ConfigResource::Config,
                                stage: ConfigStage::Verify,
                                reason: ConfigReason::Outdated,
                            },
                        };
                    }
                    if state_now == TunnelState::Connecting
                        && live_rev_now > 0
                        && live_rev_now != verified.revision
                    {
                        return ConfigSyncOutcome::PendingApply;
                    }
                    ConfigSyncOutcome::Applied {
                        revision: verified.revision,
                        emit_applied: true,
                    }
                } else {
                    if state_now == TunnelState::Connecting
                        && live_rev_now > 0
                        && live_rev_now != verified.revision
                    {
                        return ConfigSyncOutcome::PendingApply;
                    }
                    let changed = verified.revision != prev_rev
                        || verified.revision != prev_cached_rev
                        || prev_yaml_sha
                            .is_none_or(|prev| prev != sha256(verified.yaml.as_bytes()));
                    if changed {
                        ConfigSyncOutcome::Applied {
                            revision: verified.revision,
                            emit_applied: true,
                        }
                    } else {
                        ConfigSyncOutcome::Unchanged
                    }
                }
            }
            Err(SyncFailure::StaleSession) => ConfigSyncOutcome::StaleSession,
            Err(SyncFailure::Revoked) => ConfigSyncOutcome::Revoked,
            Err(SyncFailure::Network { failure, .. }) => match pushed_revision {
                Some(target) => ConfigSyncOutcome::Failed {
                    revision: target,
                    failure,
                },
                None => ConfigSyncOutcome::Unchanged,
            },
            Err(SyncFailure::Rejected {
                attempted_revision,
                failure,
                ..
            }) => {
                let still_same = self.state.lock().ok().is_some_and(|st| {
                    st.session_generation == expected_gen
                        && !st.auth_transition
                        && st.token.is_some()
                });
                if !still_same {
                    return ConfigSyncOutcome::StaleSession;
                }
                let rev = attempted_revision
                    .filter(|&r| r > 0)
                    .or(pushed_revision)
                    .unwrap_or(0);
                if rev > 0 {
                    ConfigSyncOutcome::Failed {
                        revision: rev,
                        failure,
                    }
                } else {
                    ConfigSyncOutcome::Unchanged
                }
            }
        }
    }
}

/// Sanitize and split diagnostic connection samples into valid wire batches:
/// each batch has 1..=32 sanitized entries and serialized JSON strictly under 64 KiB.
pub fn build_diagnostic_batches(raw: &[DiagnosticConnection]) -> Vec<Vec<DiagnosticConnection>> {
    const ENVELOPE_BYTES: usize = 18;

    let mut batches: Vec<Vec<DiagnosticConnection>> = Vec::new();
    let mut current: Vec<DiagnosticConnection> = Vec::new();
    let mut current_bytes: usize = ENVELOPE_BYTES;

    for entry in raw {
        let Some(clean) = entry.sanitize() else {
            continue;
        };
        let Ok(entry_len) = serde_json::to_vec(&clean).map(|v| v.len()) else {
            continue;
        };
        if ENVELOPE_BYTES + entry_len > MAX_DIAGNOSTIC_PAYLOAD_BYTES {
            continue;
        }
        let added = entry_len + usize::from(!current.is_empty());
        if !current.is_empty()
            && (current.len() >= MAX_DIAGNOSTIC_BATCH
                || current_bytes + added > MAX_DIAGNOSTIC_PAYLOAD_BYTES)
        {
            batches.push(std::mem::take(&mut current));
            current_bytes = ENVELOPE_BYTES;
        }
        let added = entry_len + usize::from(!current.is_empty());
        current_bytes += added;
        current.push(clean);
    }

    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

enum SyncFailure {
    StaleSession,
    Revoked,
    Network {
        message: String,
        failure: ConfigFailure,
    },
    Rejected {
        message: String,
        attempted_revision: Option<u64>,
        failure: ConfigFailure,
    },
}
