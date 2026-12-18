pub mod realtime;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::api::{ApiError, ControlApi};
use crate::config::{
    OperatorConfig, OperatorConfigState, revalidate_cached_config, sha256, validate_config_response,
};
use crate::host::HostBridge;
use crate::i18n::Locale;
use crate::service::realtime::{
    ClientEvent, ConfigSyncOutcome, RealtimeConfig, RealtimeControl, RealtimeCredentials,
};
use crate::storage::{PersistedState, SecretStore, StateStore};
use crate::telemetry::{FlowTracker, HourlyTracker, TrafficDeltaTracker};
use crate::types::{
    ClientRequest, DeviceInfo, DiagnosticConnection, FlowRow, HostRequest, HostResponse, Snapshot,
    TrafficReport, TunnelState, VerifiedConfig,
};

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
    /// Whether the host response includes a fresh local flow snapshot (`status` polls).
    apply_flows: bool,
    /// Establish counter baselines without attributing pre-existing bytes as new deltas
    /// (used on initial startup observation or right on login to prevent backfill/double-count).
    baseline_only: bool,
}

#[derive(Debug)]
struct ServiceState {
    persisted: PersistedState,
    token: Option<String>,
    cached_config: Option<VerifiedConfig>,
    last_host: HostResponse,
    last_error: Option<String>,
    last_sync_attempt_ms: Option<u64>,
    last_report_flush_ms: Option<u64>,
    active_session: Option<ActiveSession>,
    /// Independent local counter tracker driving persisted 35-day aggregate hourly totals.
    traffic_tracker: Option<TrafficDeltaTracker>,
    /// Per-account aggregate hourly totals (persisted last 35 days; never contains domains).
    hourly_tracker: HourlyTracker,
    /// Bounded in-memory local TCP flows (up to 2000 rows; never persisted to disk).
    flow_tracker: FlowTracker,
    /// Whether at least one host response has been observed since startup.
    has_observed_host: bool,
    /// Effective TCP diagnostics flag: enabled automatically across sessions for newly signed-in
    /// managed accounts (`persisted.diagnostics_auto`), or session-scoped when opted in on legacy
    /// stored sessions.
    diagnostics: bool,
    /// Tracks whether an initial/prior storage read failed so we never erase stored credentials
    /// or overwrite persisted state on transient read errors (e.g., locked Keychain).
    state_load_failed: bool,
    token_load_failed: bool,
    config_load_failed: bool,
    /// Set if an expired cached config was discarded at startup so an already-running tunnel
    /// gets disconnected if renewal fails on the next status poll.
    expired_config_pending_disconnect: bool,
    /// Monotonic authentication session generation mirrored in `RealtimeControl` so WebSocket
    /// workers immediately abort and never stale-send across logout, revocation, or account switch.
    session_generation: u64,
    /// True while a login switch, logout, or revocation transition is actively mutating session state.
    auth_transition: bool,
    /// Monotonic wall-clock timestamp of the most recent host bridge observation.
    last_host_observed_at: Option<Instant>,
}

/// Core Dingo controller orchestrating account auth, Keychain credentials, signed cloud config sync,
/// revocation handling, opt-in aggregate reporting, opt-in session diagnostics, and macOS tunnel
/// host bridge calls.
pub struct DingoService {
    operator: OperatorConfigState,
    api: Arc<dyn ControlApi>,
    host: Arc<dyn HostBridge>,
    state_store: Arc<dyn StateStore>,
    secret_store: Arc<dyn SecretStore>,
    clock: Arc<dyn Clock>,
    /// Serializes all mutating, network, and host operations so overlapping/cross-account requests
    /// never race or overwrite newer state. Passive `Status` uses `try_lock` to avoid queuing a
    /// status backlog behind slow operations.
    op_lock: Mutex<()>,
    state: Mutex<ServiceState>,
    realtime_control: Arc<RealtimeControl>,
    realtime_started: AtomicBool,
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
        let mut init_error: Option<String> = None;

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
        // Never erase persisted metadata or Keychain items on read failure (e.g. locked Keychain).
        if !state_load_failed && !token_load_failed {
            if token.is_none()
                && (persisted.account.is_some()
                    || persisted.reporting
                    || persisted.diagnostics_auto
                    || !persisted.pending_reports.is_empty())
            {
                persisted.account = None;
                persisted.reporting = false;
                persisted.diagnostics_auto = false;
                persisted.pending_reports.clear();
                let _ = state_store.save(&persisted);
            } else if token.is_some() && persisted.account.is_none() {
                // Orphan token without account metadata: clean it up safely.
                let _ = secret_store.delete_token();
                let _ = secret_store.delete_config();
                token = None;
                if persisted.reporting
                    || persisted.diagnostics_auto
                    || !persisted.pending_reports.is_empty()
                {
                    persisted.reporting = false;
                    persisted.diagnostics_auto = false;
                    persisted.pending_reports.clear();
                    let _ = state_store.save(&persisted);
                }
            }
        }

        let (mut cached_config, config_load_failed) = match secret_store.get_config() {
            Ok(cfg) => (cfg, false),
            Err(e) => {
                // Read failure (e.g. locked Keychain or I/O error): surface error without erasing.
                if init_error.is_none() {
                    init_error = Some(e);
                }
                (None, true)
            }
        };

        let mut expired_config_pending_disconnect = false;

        // Verify any cached config immediately against pinned operator key, deviceId, expiry,
        // and anti-rollback floor — but ONLY when persisted state loaded cleanly so we have
        // the real device_id and min_revision.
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
                let _ = secret_store.delete_config();
            } else if cfg.revision > persisted.min_revision {
                persisted.min_revision = cfg.revision;
                let _ = state_store.save(&persisted);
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
            persisted.diagnostics_auto
        } else {
            false
        };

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
            auth_transition: false,
            last_host_observed_at: None,
        };

        Self {
            operator,
            api,
            host,
            state_store,
            secret_store,
            clock,
            op_lock: Mutex::new(()),
            state: Mutex::new(service_state),
            realtime_control,
            realtime_started: AtomicBool::new(false),
        }
    }

    /// Start the background authenticated WebSocket worker (`/v1/events`) for this `Arc<DingoService>`.
    ///
    /// Idempotent (safe to call more than once) and holds only `Weak<Self>`, so retired services
    /// are never kept alive and terminate the worker immediately on drop.
    pub fn start_realtime(self: &Arc<Self>) {
        self.start_realtime_with_config(RealtimeConfig::default());
    }

    /// Start the background WebSocket worker with explicit timing/TLS configuration (for tests).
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

    fn begin_auth_transition(&self, st: &mut ServiceState) {
        st.auth_transition = true;
        st.session_generation = self.realtime_control.begin_auth_transition();
    }

    fn finish_auth_transition(&self, st: &mut ServiceState) {
        st.auth_transition = false;
        let active = self.operator.is_configured()
            && !st.state_load_failed
            && !st.token_load_failed
            && st.token.is_some()
            && st.persisted.account.is_some();
        st.session_generation = self.realtime_control.finish_auth_transition(active);
    }

    fn effective_revision(st: &ServiceState) -> u64 {
        if st.last_host.revision > 0 {
            st.last_host.revision
        } else {
            st.cached_config.as_ref().map_or(0, |c| c.revision)
        }
    }

    /// Dispatch a raw JSON request string from JS (`Dingo.request`) and always return a JSON `Snapshot`.
    pub fn handle_request_json(&self, raw: &str) -> String {
        let locale = Locale::from_request_json(raw);
        let req = match serde_json::from_str::<ClientRequest>(raw) {
            Ok(r) => r,
            Err(e) => {
                let mut snap = self.current_snapshot();
                snap.error = Some(format!("Invalid request payload: {e}"));
                snap.localize_error(locale);
                return snap.to_json_string();
            }
        };
        let mut snap = self.handle_request(req);
        snap.localize_error(locale);
        snap.to_json_string()
    }

    /// Execute one typed client request and return the resulting `Snapshot`.
    ///
    /// Mutating/explicit requests are strictly serialized via `op_lock`. Passive `Status` polls
    /// use `try_lock` and return the latest consistent snapshot immediately when another operation
    /// is already running, preventing queued status backlogs behind slow connect/sync calls.
    pub fn handle_request(&self, req: ClientRequest) -> Snapshot {
        if matches!(req, ClientRequest::Status) {
            return match self.op_lock.try_lock() {
                Ok(_guard) => self.handle_status_locked(),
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
            ClientRequest::Status => self.handle_status_locked(),
            ClientRequest::Login { email, password } => self.handle_login_locked(&email, &password),
            ClientRequest::Connect => self.handle_connect_locked(),
            ClientRequest::Disconnect => self.handle_disconnect_locked(),
            ClientRequest::Sync => self.handle_sync_locked(true),
            ClientRequest::Logout => self.handle_logout_locked(),
            ClientRequest::Reporting { enabled } => self.handle_set_reporting_locked(enabled),
            ClientRequest::Diagnostics { enabled } => self.handle_set_diagnostics_locked(enabled),
        }
    }

    /// Retry any previously failed startup storage reads (e.g. after macOS Keychain unlocks)
    /// without ever erasing stored credentials or state on continued failure.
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

            // Reconcile account and token only once both state and token reads succeeded.
            if !st.state_load_failed && !st.token_load_failed {
                if st.token.is_none()
                    && (st.persisted.account.is_some()
                        || st.persisted.reporting
                        || st.persisted.diagnostics_auto
                        || !st.persisted.pending_reports.is_empty())
                {
                    st.persisted.account = None;
                    st.persisted.reporting = false;
                    st.persisted.diagnostics_auto = false;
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
                        || !st.persisted.pending_reports.is_empty()
                    {
                        st.persisted.reporting = false;
                        st.persisted.diagnostics_auto = false;
                        st.persisted.pending_reports.clear();
                        let _ = self.state_store.save(&st.persisted);
                    }
                } else if st.token.is_some()
                    && let Some(acct) = st.persisted.account.clone()
                {
                    if st.persisted.diagnostics_auto {
                        st.diagnostics = true;
                    }
                    if st.hourly_tracker.is_empty()
                        && let Ok(saved_hours) = self.state_store.load_hours(&acct)
                    {
                        st.hourly_tracker.load_from(saved_hours, self.clock.now_ms());
                    }
                }
            }

            // Validate cached config once both state and config reads succeeded.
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
                // Storage fully recovered; clear any prior startup read error.
                st.last_error = self.operator.misconfiguration_error().map(str::to_owned);
            }

            let now_active = self.operator.is_configured()
                && !st.state_load_failed
                && !st.token_load_failed
                && st.token.is_some()
                && st.persisted.account.is_some();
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
        let connected_at = match st.last_host.state {
            TunnelState::Connected | TunnelState::Disconnecting => st.last_host.connected_at,
            _ => None,
        };

        let revision = Self::effective_revision(st);

        let error = st
            .last_error
            .clone()
            .or_else(|| st.last_host.error.clone());

        let authenticated =
            st.persisted.account.is_some() && st.token.is_some() && !st.state_load_failed;
        let (active_tcp, hours, flows, partial) = if authenticated {
            let active = if st.last_host.state == TunnelState::Connected {
                st.flow_tracker.active_tcp()
            } else {
                0
            };
            (
                active,
                st.hourly_tracker.snapshot(self.clock.now_ms()),
                st.flow_tracker.snapshot(),
                st.flow_tracker.is_partial(),
            )
        } else {
            (0, Vec::new(), Vec::new(), false)
        };

        Snapshot {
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

    /// Return `(revision, expiresAt)` for renewing the active extension's deadline ONLY when we
    /// hold a signed, non-expired, non-rolled-back config valid for the current device and active
    /// tunnel revision.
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

    fn handle_status_locked(&self) -> Snapshot {
        self.try_recover_storage_locked();

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let (diag_requested, renewal_rev, renewal_exp) = {
            let Ok(st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            let diag = st.diagnostics && st.token.is_some() && self.operator.is_configured();
            let (rev, exp) = match self.valid_renewal_deadline(&st, now_secs) {
                Some((r, e)) => (Some(r), Some(e)),
                None => (None, None),
            };
            (diag, rev, exp)
        };

        let mut host_resp = self
            .host
            .request(&HostRequest::status_with_renewal(
                diag_requested,
                renewal_rev,
                renewal_exp,
            ));
        let diagnostic_batch = if diag_requested {
            std::mem::take(&mut host_resp.connections)
        } else {
            host_resp.connections.clear();
            Vec::new()
        };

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
            );

            // End of an active tunnel session clears session-scoped diagnostics for legacy
            // sessions; managed accounts with `diagnostics_auto` stay armed for subsequent
            // connected sessions.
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

            // On passive status polls: keep Unconfigured clean (the UI renders guidance from
            // `configured: false`), while surfacing explicit Misconfigured diagnostics.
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

            let sync_due =
                signed_in && (needs_expiry_check || self.is_background_sync_due(&st, now_ms));
            let flush_due = signed_in
                && st.persisted.reporting
                && !st.persisted.pending_reports.is_empty()
                && st
                    .last_report_flush_ms
                    .is_none_or(|t| now_ms.saturating_sub(t) >= REPORT_FLUSH_RETRY_MS);

            // Only send non-empty diagnostic batches while still opted in, signed in, and connected.
            let diag_payload = if signed_in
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
            (sync_due, flush_due, needs_expiry_check, diag_payload, snap)
        };

        if !should_sync && !should_flush_reports && !check_expiry && diag_to_send.is_none() {
            return auth_snapshot;
        }

        // Send best-effort completed-TCP diagnostics batches (never persisted to disk).
        if let Some((token, batch)) = diag_to_send {
            self.send_diagnostics_best_effort_locked(&token, &batch);
        }

        // Run background sync if due (e.g., periodic refresh, nearing expiry, or expired).
        if should_sync {
            let _ = self.perform_sync_locked(false);
        }

        // Enforce config expiry if cached config is still expired after renewal attempt.
        self.enforce_config_expiry_locked();

        // Flush any queued aggregate reports (no-op if revocation occurred during sync or diagnostics).
        if should_flush_reports {
            self.flush_pending_reports_locked();
        }

        self.current_snapshot()
    }

    fn is_background_sync_due(&self, st: &ServiceState, now_ms: u64) -> bool {
        let now_secs = now_ms / 1000;

        // If we recently tried syncing, honor backoff to avoid hammering the server every 2s poll.
        if let Some(last_attempt) = st.last_sync_attempt_ms {
            let elapsed = now_ms.saturating_sub(last_attempt);
            if elapsed < SYNC_RETRY_BACKOFF_MS {
                return false;
            }
            // If cached config is still healthy, matches the live tunnel revision, and is not
            // nearing expiry, wait for full interval.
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

    /// Enforce configuration expiration: purge any expired cached configuration and disconnect
    /// an active tunnel whose configuration expired without successful renewal.
    fn enforce_config_expiry_locked(&self) {
        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;

        let (need_disconnect, need_purge_config) = {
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

            if active_tunnel {
                self.finalize_active_session(&mut st, now_ms);
                if !st.persisted.diagnostics_auto {
                    st.diagnostics = false;
                }
                st.cached_config = None;
                st.expired_config_pending_disconnect = false;
                (true, is_expired)
            } else {
                st.cached_config = None;
                st.expired_config_pending_disconnect = false;
                (false, is_expired)
            }
        };

        if need_purge_config {
            let _ = self.secret_store.delete_config();
        }

        if need_disconnect {
            let disc_resp = self.host.request(&HostRequest::disconnect());
            let after_ms = self.clock.now_ms();
            if let Ok(mut st) = self.state.lock() {
                self.observe_host_response(
                    &mut st,
                    disc_resp,
                    after_ms,
                    ObserveOpts {
                        apply_flows: false,
                        baseline_only: false,
                    },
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
            self.flush_pending_reports_locked();
        }
    }

    fn handle_login_locked(&self, email: &str, password: &str) -> Snapshot {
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

        // Store bearer token in secure storage (Keychain on macOS).
        if let Err(err) = self.secret_store.set_token(&login_resp.token) {
            return self.fail_and_snapshot(format!("Failed to save credentials securely: {err}"));
        }

        // Immediately abort any prior WebSocket session (account switch or re-login with new token)
        // before disconnecting the old tunnel or syncing the new account.
        if let Ok(mut st) = self.state.lock() {
            self.begin_auth_transition(&mut st);
        }

        let switching_account = prev_account.as_deref() != Some(login_resp.account.as_str());
        let disconnect_resp = if switching_account && was_active {
            Some(self.host.request(&HostRequest::disconnect()))
        } else {
            None
        };

        let loaded_hours = self
            .state_store
            .load_hours(&login_resp.account)
            .unwrap_or_default();

        // Update persisted account metadata. If switching accounts, reset revision floor,
        // queued reports, and local in-memory session telemetry so nothing leaks across accounts.
        // For new managed logins, enable aggregate reporting and diagnostics by default (with no
        // backfill prior to sign-in).
        {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
            };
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
                let _ = self.secret_store.delete_config();
            } else {
                // Re-authenticating the same account starts reporting deltas forward from sign-in
                // without backfilling any prior opted-out traffic.
                st.active_session = None;
            }
            if let Some(disc) = disconnect_resp {
                self.observe_host_response(
                    &mut st,
                    disc,
                    now_ms,
                    ObserveOpts {
                        apply_flows: false,
                        baseline_only: true,
                    },
                );
            }
            st.persisted.account = Some(login_resp.account.clone());
            st.persisted.reporting = true;
            st.persisted.diagnostics_auto = true;
            st.token = Some(login_resp.token.clone());
            st.token_load_failed = false;
            st.config_load_failed = false;
            st.diagnostics = true;
            st.last_error = None;
            st.hourly_tracker.load_from(loaded_hours, now_ms);
            if let Err(err) = self.state_store.save(&st.persisted) {
                st.last_error = Some(err);
            }
        }

        // Immediately sync signed config so the account is ready to connect with one click.
        let _ = self.perform_sync_locked(true);

        // Refresh host status so returned snapshot accurately reflects current tunnel state.
        // Pass diagnostics=false here and baseline_only=true so no pre-authorization connections
        // or pre-login byte counters are ever collected or backfilled.
        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;
        let (renewal_rev, renewal_exp) = self
            .state
            .lock()
            .ok()
            .and_then(|st| self.valid_renewal_deadline(&st, now_secs))
            .map_or((None, None), |(r, e)| (Some(r), Some(e)));
        let host_resp = self.host.request(&HostRequest::status_with_renewal(
            false,
            renewal_rev,
            renewal_exp,
        ));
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
        );
        self.finish_auth_transition(&mut st);
        self.build_snapshot(&st)
    }

    fn handle_connect_locked(&self) -> Snapshot {
        self.try_recover_storage_locked();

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

        // Always try to sync a fresh signed config before connecting.
        // If offline (network error) and we still hold a valid, non-expired, non-rolled-back,
        // re-verified cached config bound to this device, fall back to the verified cache.
        // On revocation (401), rollback, expiry, or invalid signature, never connect.
        let config_to_apply = match self.perform_sync_locked(true) {
            Ok(fresh) => fresh,
            Err(SyncFailure::Revoked) => {
                // `perform_sync_locked` already handled full revocation cleanup + disconnect.
                return self.current_snapshot();
            }
            Err(SyncFailure::Network(net_msg)) => {
                if let Some(cached) = valid_cached {
                    // Re-verify once more right before handing YAML to the host bridge.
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
                        self.enforce_config_expiry_locked();
                        return self.fail_and_snapshot(format!(
                            "Cached configuration has expired and server is unreachable: {net_msg}"
                        ));
                    }
                } else {
                    if had_expired_cache {
                        self.enforce_config_expiry_locked();
                        return self.fail_and_snapshot(format!(
                            "Cached configuration has expired and server is unreachable: {net_msg}"
                        ));
                    }
                    return self.fail_and_snapshot(net_msg);
                }
            }
            Err(SyncFailure::Rejected { message: msg, .. }) => {
                self.enforce_config_expiry_locked();
                return self.fail_and_snapshot(msg);
            }
        };

        let diag_enabled = self
            .state
            .lock()
            .ok()
            .is_some_and(|st| st.diagnostics || st.persisted.diagnostics_auto);
        let host_resp = self.host.request(&HostRequest::connect(
            config_to_apply.yaml,
            config_to_apply.revision,
            diag_enabled,
            config_to_apply.expires_at,
        ));

        let now_ms = self.clock.now_ms();
        let Ok(mut st) = self.state.lock() else {
            return Snapshot::error_snapshot(true, "Dingo internal state lock failed.");
        };
        if st.persisted.diagnostics_auto {
            st.diagnostics = true;
        }
        let has_flows = !host_resp.flows.is_empty() || host_resp.active_tcp > 0;
        self.observe_host_response(
            &mut st,
            host_resp,
            now_ms,
            ObserveOpts {
                apply_flows: has_flows,
                baseline_only: false,
            },
        );
        // Host errors live in `st.last_host.error` so DingoHost.m can clear them autonomously
        // (for example, once deferred macOS system extension approval completes).
        st.last_error = None;
        self.build_snapshot(&st)
    }

    fn handle_disconnect_locked(&self) -> Snapshot {
        self.try_recover_storage_locked();
        let now_ms = self.clock.now_ms();

        // Snapshot latest traffic before tearing down the session so final delta isn't lost.
        // Disable engine diagnostics immediately for the ending session; preserve auto-arming
        // only for managed accounts (`persisted.diagnostics_auto`) on subsequent connects.
        let pre_status = self.host.request(&HostRequest::status(false));
        if let Ok(mut st) = self.state.lock() {
            st.last_error = None;
            if !st.persisted.diagnostics_auto {
                st.diagnostics = false;
            }
            st.expired_config_pending_disconnect = false;
            let baseline_only = !st.has_observed_host;
            self.observe_host_response(
                &mut st,
                pre_status,
                now_ms,
                ObserveOpts {
                    apply_flows: true,
                    baseline_only,
                },
            );
            self.finalize_active_session(&mut st, now_ms);
        }

        let host_resp = self.host.request(&HostRequest::disconnect());
        let after_ms = self.clock.now_ms();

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
            );
            st.last_error = None;
        }

        // Best-effort flush of finalized aggregate traffic report while still signed in.
        self.flush_pending_reports_locked();
        self.current_snapshot()
    }

    fn handle_sync_locked(&self, user_initiated: bool) -> Snapshot {
        self.try_recover_storage_locked();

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

        let _ = self.perform_sync_locked(user_initiated);
        self.enforce_config_expiry_locked();
        self.flush_pending_reports_locked();
        self.current_snapshot()
    }

    fn handle_logout_locked(&self) -> Snapshot {
        self.try_recover_storage_locked();
        let now_ms = self.clock.now_ms();

        // Invalidate the realtime session generation immediately so no WebSocket frames are sent
        // while disconnecting, flushing final reports, or calling `POST /v1/logout`.
        if let Ok(mut st) = self.state.lock() {
            self.begin_auth_transition(&mut st);
        }

        // Capture final traffic counters and disconnect tunnel first.
        let pre_status = self.host.request(&HostRequest::status(false));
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
            let baseline_only = !st.has_observed_host;
            self.observe_host_response(
                &mut st,
                pre_status,
                now_ms,
                ObserveOpts {
                    apply_flows: true,
                    baseline_only,
                },
            );
            self.finalize_active_session(&mut st, now_ms);
            (st.token.clone(), st.persisted.reporting)
        };

        let disconnect_resp = self.host.request(&HostRequest::disconnect());

        // Best-effort flush of opt-in report before revoking server token.
        if reporting_enabled && token_opt.is_some() {
            self.flush_pending_reports_locked();
        }

        // Best-effort server-side revocation (`POST /v1/logout`). Always wipe local credentials even
        // if offline or if token was already revoked.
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

        let _ = self.secret_store.delete_token();
        let _ = self.secret_store.delete_config();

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
        st.persisted.min_revision = 0;
        st.persisted.pending_reports.clear();
        if !st.state_load_failed {
            let _ = self.state_store.save(&st.persisted);
        }

        st.last_host = disconnect_resp;
        st.last_host_observed_at = Some(Instant::now());
        st.last_error = logout_warning;
        self.finish_auth_transition(&mut st);
        self.build_snapshot(&st)
    }

    fn handle_set_reporting_locked(&self, enabled: bool) -> Snapshot {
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
                // Opting out immediately discards any unsent queued reports and resets session baseline.
                st.persisted.pending_reports.clear();
                st.active_session = None;
            } else if st.last_host.state == TunnelState::Connected {
                // Opting in mid-session starts tracking deltas from the current counters forward
                // (never retroactively reporting traffic accumulated while opted out).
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
            self.flush_pending_reports_locked();
        }
        self.current_snapshot()
    }

    fn handle_set_diagnostics_locked(&self, enabled: bool) -> Snapshot {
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

        let now_ms = self.clock.now_ms();
        let now_secs = now_ms / 1000;
        let (renewal_rev, renewal_exp) = {
            let Ok(mut st) = self.state.lock() else {
                return Snapshot::error_snapshot(
                    self.operator.is_configured(),
                    "Dingo internal state lock failed.",
                );
            };
            st.last_error = None;
            st.diagnostics = enabled;
            if !enabled && st.persisted.diagnostics_auto {
                // Explicit opt-out disables automatic diagnostics for subsequent sessions too.
                st.persisted.diagnostics_auto = false;
                if !st.state_load_failed {
                    let _ = self.state_store.save(&st.persisted);
                }
            }
            match self.valid_renewal_deadline(&st, now_secs) {
                Some((r, e)) => (Some(r), Some(e)),
                None => (None, None),
            }
        };

        // Propagate opt-in / opt-out immediately to the Apple host bridge so the running
        // extension toggles `dingo_enable_diagnostics` right away. Discard any connections
        // returned here (no delayed sends after opt-out or pre-opt-in carryover).
        let mut host_resp = self.host.request(&HostRequest::status_with_renewal(
            enabled,
            renewal_rev,
            renewal_exp,
        ));
        host_resp.connections.clear();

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
        );
        self.build_snapshot(&st)
    }

    /// Best-effort upload of sanitized completed-TCP diagnostic samples to `POST /v1/diagnostics`.
    ///
    /// Selects only allowed fields, caps batches at 32 entries and under 64 KiB, never persists
    /// samples to disk, and never queues failed batches across sessions or opt-out.
    /// Revocation (`HTTP 401`) disconnects the tunnel and purges credentials identically to `/v1/reports`.
    fn send_diagnostics_best_effort_locked(
        &self,
        token: &str,
        connections: &[DiagnosticConnection],
    ) {
        let Some(op) = self.operator.as_configured() else {
            return;
        };
        let batches = build_diagnostic_batches(connections);
        for batch in batches {
            if batch.is_empty() {
                continue;
            }
            // Re-verify diagnostics is still opted in before sending each batch.
            let still_enabled = self
                .state
                .lock()
                .ok()
                .is_some_and(|st| st.diagnostics && st.token.as_deref() == Some(token));
            if !still_enabled {
                return;
            }
            match self.api.post_diagnostics(&op.api_url, token, &batch) {
                Ok(()) => {}
                Err(ApiError::Unauthorized(_)) => {
                    self.handle_revocation_locked(
                        "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                    );
                    return;
                }
                Err(_) => {
                    // Best effort: drop on transient/server error without storing to disk.
                    return;
                }
            }
        }
    }

    /// Fetch, verify, persist, and (if tunnel is connected and revision/YAML changed) live-reload
    /// the signed cloud configuration.
    ///
    /// If a live reload fails, preserves the previously applied valid cached configuration,
    /// revision, and anti-rollback floor instead of overwriting them with the failed candidate.
    /// If the tunnel is already connected with identical revision and YAML but an extended
    /// `expiresAt`, pushes a deadline renewal via `status` immediately.
    fn perform_sync_locked(&self, record_error: bool) -> Result<VerifiedConfig, SyncFailure> {
        let op = match self.require_operator() {
            Ok(op) => op,
            Err(msg) => {
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Rejected {
                    message: msg,
                    attempted_revision: None,
                });
            }
        };

        let (token, device_id, effective_min_revision, prev_cached, is_connected, live_rev, diag_enabled) = {
            let Ok(mut st) = self.state.lock() else {
                return Err(SyncFailure::Rejected {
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
                st.diagnostics,
            )
        };

        let raw_config = match self.api.get_config(&op.api_url, &token) {
            Ok(cfg) => cfg,
            Err(ApiError::Unauthorized(_)) => {
                self.handle_revocation_locked(
                    "Session expired or was revoked. Tunnel disconnected; please sign in again.",
                );
                return Err(SyncFailure::Revoked);
            }
            Err(ApiError::Network(msg)) => {
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Network(msg));
            }
            Err(err) => {
                let msg = err.user_message();
                if record_error && let Ok(mut st) = self.state.lock() {
                    st.last_error = Some(msg.clone());
                }
                return Err(SyncFailure::Rejected {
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
            // Apply reload BEFORE committing the candidate config to secret_store / cached_config /
            // min_revision so a failed reload preserves the valid applied config and revision.
            let reload_resp = self.host.request(&HostRequest::reload(
                verified.yaml.clone(),
                verified.revision,
                diag_enabled,
                verified.expires_at,
            ));
            let now_ms = self.clock.now_ms();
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
                    // Keep non-connected host errors solely in `st.last_host.error` so host
                    // recovery can clear them; store in `st.last_error` when tunnel stayed
                    // connected or host omitted an explicit error string.
                    if st.last_host.state == TunnelState::Connected || !host_has_error {
                        st.last_error = Some(err_msg.clone());
                    }
                }
                return Err(SyncFailure::Rejected {
                    message: err_msg,
                    attempted_revision: Some(verified.revision),
                });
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
                    );
                    st.last_error = Some(err.clone());
                }
                return Err(SyncFailure::Rejected {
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
                );
            }

            return Ok(verified);
        }

        // No reload required: persist the verified config (initial prefetch, disconnected sync,
        // or connected deadline renewal with unchanged YAML/revision).
        if let Err(err) = self.secret_store.set_config(&verified) {
            if let Ok(mut st) = self.state.lock() {
                st.last_error = Some(err.clone());
            }
            return Err(SyncFailure::Rejected {
                message: err,
                attempted_revision: Some(verified.revision),
            });
        }

        {
            let Ok(mut st) = self.state.lock() else {
                return Err(SyncFailure::Rejected {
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

        // If connected with identical revision/YAML and a newer expiry deadline, renew the active
        // extension's deadline immediately over status IPC.
        if is_connected && verified.expires_at > prev_expires_at {
            let mut renew_resp = self.host.request(&HostRequest::status_with_renewal(
                diag_enabled,
                Some(verified.revision),
                Some(verified.expires_at),
            ));
            let batch = if diag_enabled {
                std::mem::take(&mut renew_resp.connections)
            } else {
                renew_resp.connections.clear();
                Vec::new()
            };
            let now_ms = self.clock.now_ms();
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
                st.diagnostics && st.last_host.state == TunnelState::Connected && !batch.is_empty()
            } else {
                false
            };
            if send_diag {
                self.send_diagnostics_best_effort_locked(&token, &batch);
            }
        }

        Ok(verified)
    }

    /// Handle HTTP 401 or WebSocket `session.revoked` revocation: disconnect active tunnel,
    /// purge token and cached config, clear signed-in state, and surface a clear message.
    fn handle_revocation_locked(&self, reason: &str) {
        if let Ok(mut st) = self.state.lock() {
            self.begin_auth_transition(&mut st);
        }
        let disconnect_resp = self.host.request(&HostRequest::disconnect());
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
            st.persisted.min_revision = 0;
            st.persisted.pending_reports.clear();
            if !st.state_load_failed {
                let _ = self.state_store.save(&st.persisted);
            }

            st.last_host = disconnect_resp;
            st.last_host_observed_at = Some(Instant::now());
            st.last_error = Some(reason.to_owned());
            self.finish_auth_transition(&mut st);
        }
    }

    /// Update in-memory tunnel state from a host bridge response, maintain local-only TCP flows
    /// and 35-day aggregate hourly history (independent of server reporting consent), and track
    /// aggregate traffic report intervals.
    fn observe_host_response(
        &self,
        st: &mut ServiceState,
        mut resp: HostResponse,
        now_ms: u64,
        opts: ObserveOpts,
    ) {
        let prev_state = st.last_host.state;
        let prev_rev = Self::effective_revision(st);
        let prev_active_nonzero =
            prev_state == TunnelState::Connected && st.flow_tracker.active_tcp() > 0;
        // Never retain raw diagnostic connection entries inside ServiceState.
        resp.connections.clear();
        let incoming_flows = std::mem::take(&mut resp.flows);
        let incoming_active_tcp = resp.active_tcp;
        let incoming_partial = resp.partial;

        st.last_host = resp.clone();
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

        // 1. Update local-only TCP flow history (bounded in memory, independent of reporting/diagnostics).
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
            TunnelState::Error => {
                // Preserve flow session state across transient status query errors so a returning
                // Connected response for the same `connected_at` does not clear in-session flows.
            }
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
            TunnelState::Connecting => {
                // Defer clearing a prior ended session until Connected so failed connect attempts
                // keep the last session visible and mid-session reasserting does not disturb flows.
            }
        }

        let new_state = st.last_host.state;
        let new_rev = Self::effective_revision(st);
        let new_active_nonzero =
            new_state == TunnelState::Connected && st.flow_tracker.active_tcp() > 0;
        if !st.auth_transition
            && (new_state != prev_state
                || new_rev != prev_rev
                || new_active_nonzero != prev_active_nonzero)
        {
            self.realtime_control.notify_state_changed();
        }

        // 2. Update persisted 35-day aggregate hourly totals from actual byte deltas
        //    (independent of server reporting; only aggregate hours are persisted, never domains).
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
                    // Finalize prior session if one existed with unqueued traffic.
                    self.finalize_active_session(st, now_ms);

                    // If we transitioned into a brand new session after authorization and already
                    // observed bytes, start baseline from 0 so first-interval bytes are captured.
                    // On baseline-only observations (startup / re-login) or mid-session counter
                    // resets, start from current totals so pre-auth traffic is never backfilled.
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
            TunnelState::Connecting | TunnelState::Disconnecting => {
                // Keep active_session until disconnect completes so final counters aren't dropped.
            }
        }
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
    ///
    /// Reports carry stable UUIDs (`id`) so retries after transient failures are idempotent on the server.
    pub fn flush_pending_reports(&self) {
        let Ok(_guard) = self.op_lock.lock() else {
            return;
        };
        self.flush_pending_reports_locked();
    }

    fn flush_pending_reports_locked(&self) {
        let Some(op) = self.operator.as_configured() else {
            return;
        };

        let (token, reports) = {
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
            (token, st.persisted.pending_reports.clone())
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
                    // Permanent client error (e.g. 400 invalid or 409 conflict): drop malformed/conflicting item so queue doesn't stall.
                    sent_ids.push(report.id.clone());
                }
                Err(_) => {
                    // Transient network or 5xx/429 error: keep remaining reports queued for retry.
                    break;
                }
            }
        }

        if revoked {
            self.handle_revocation_locked(
                "Session expired or was revoked. Tunnel disconnected; please sign in again.",
            );
            return;
        }

        if !sent_ids.is_empty() && let Ok(mut st) = self.state.lock() {
            st.persisted
                .pending_reports
                .retain(|r| !sent_ids.contains(&r.id));
            if st.persisted.pending_reports.is_empty() {
                // All pending reports delivered: clear retry backoff so the next 10s interval flushes immediately.
                st.last_report_flush_ms = None;
            }
            let _ = self.state_store.save(&st.persisted);
        }
    }

    fn build_snapshot_with_error(&self, st: &ServiceState, msg: String) -> Snapshot {
        let mut snap = self.build_snapshot(st);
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
        let revision = Self::effective_revision(&st);
        let active_tcp = if state == TunnelState::Connected {
            st.flow_tracker.active_tcp()
        } else {
            0
        };
        Some(ClientEvent::Heartbeat {
            revision,
            state,
            uploaded: st.last_host.uploaded,
            downloaded: st.last_host.downloaded,
            active_tcp,
            device_info,
        })
    }

    pub(crate) fn realtime_active_flows(&self, expected_gen: u64) -> Option<(Vec<FlowRow>, bool)> {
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
        let _ = self.handle_status_locked();
    }

    pub(crate) fn handle_realtime_session_revoked(&self, expected_gen: u64) {
        let Ok(_guard) = self.op_lock.lock() else {
            return;
        };
        let valid = self.state.lock().ok().is_some_and(|st| {
            st.session_generation == expected_gen
                && !st.auth_transition
                && st.token.is_some()
        });
        if !valid {
            return;
        }
        self.handle_revocation_locked(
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

        let sync_res = self.perform_sync_locked(false);
        self.enforce_config_expiry_locked();

        match sync_res {
            Ok(verified) => {
                let (state_now, live_rev_now) = {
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
                    (st.last_host.state, st.last_host.revision)
                };

                if let Some(target) = pushed_revision {
                    if target > 0 && verified.revision < target {
                        return ConfigSyncOutcome::Failed { revision: target };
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
            Err(SyncFailure::Revoked) => ConfigSyncOutcome::Revoked,
            Err(SyncFailure::Network(_)) => match pushed_revision {
                Some(target) => ConfigSyncOutcome::Failed { revision: target },
                None => ConfigSyncOutcome::Unchanged,
            },
            Err(SyncFailure::Rejected {
                attempted_revision, ..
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
                    ConfigSyncOutcome::Failed { revision: rev }
                } else {
                    ConfigSyncOutcome::Unchanged
                }
            }
        }
    }
}

/// Sanitize and split diagnostic connection samples into valid wire batches:
/// each batch has 1..=32 sanitized entries and serialized JSON strictly under 64 KiB.
fn build_diagnostic_batches(raw: &[DiagnosticConnection]) -> Vec<Vec<DiagnosticConnection>> {
    // Base JSON envelope: {"connections":[]} = 18 bytes.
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
    Revoked,
    Network(String),
    Rejected {
        message: String,
        attempted_revision: Option<u64>,
    },
}
