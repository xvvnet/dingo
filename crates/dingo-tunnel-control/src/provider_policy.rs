//! Shared Rust health-recovery state machine and configuration-application policy
//! for the iOS Packet Tunnel Provider (`net.xvv.dingo.ios.tunnel`).
//!
//! Apple (`DingoPacketTunnelProvider.m`) stays responsible for OS network events,
//! invoking the packet tunnel engine and health probes, and applying `NETunnelNetworkSettings`.
//! All recovery transitions (double-confirmation on probe timeout, path and lifecycle
//! generation staleness guards, physical interface handoff detection, coalescing/backpressure)
//! and configuration application rules (expiry protection, diagnostics forced off, two-phase
//! IPv6 reload sequencing, rollback vs. cancellation) live here so they are unit-tested once
//! in Rust and shared via the minimal C ABI in `include/dingo_tunnel_control.h`.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dingo_core::types::ControlErrorKind;

/// Default in-TUN DNS health probe timeout in milliseconds.
pub const HEALTH_PROBE_TIMEOUT_MS: i32 = 1500;
/// `meow_tun_health_probe` return code indicating healthy data path.
pub const HEALTH_PROBE_OK: i32 = 0;
/// `meow_tun_health_probe` return code indicating probe timeout (eligible for confirmation retry).
pub const HEALTH_PROBE_TIMEOUT: i32 = -2;
/// `MEOW_NETWORK_KIND_NONE` (matches `meow_core.h`).
pub const NETWORK_KIND_NONE: i32 = 0;

/// Domain error codes matching `DingoTunnelErrorDomain` in `platform/ios/Shared/DingoIOSIPC.h`.
pub const ERR_MISSING_CONFIG: i32 = 3001;
pub const ERR_ENGINE_NOT_RUNNING: i32 = 3005;
pub const ERR_CONFIG_EXPIRED: i32 = 3010;
pub const ERR_RECOVERY_FAILED: i32 = 3020;

/// Convert canonical [`ControlErrorKind`] to its `DingoTunnelErrorKind` C enum code (`1..=11`).
pub fn error_kind_code(kind: Option<ControlErrorKind>) -> u32 {
    match kind {
        None => 0,
        Some(k) => ControlErrorKind::ALL
            .iter()
            .position(|&candidate| candidate == k)
            .map_or(0, |idx| (idx + 1) as u32),
    }
}

/// Recovery action kind matching `DingoProviderRecoveryActionKind` in `dingo_tunnel_control.h`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryActionKind {
    Ignore = 0,
    PathUnavailable = 1,
    RunProbe = 2,
    RestartEngine = 3,
    Healthy = 4,
    CancelTunnel = 5,
}

/// Redacted timeout classification matching `DingoProviderTimeoutKind`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    None = 0,
    HealthProbe = 1,
    SettingsUpdate = 2,
}

/// Redacted trace outcome matching `DingoProviderTraceOutcome`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceOutcome {
    None = 0,
    Timeout = 1,
    Failed = 2,
}

/// Config policy rejection reason matching `DingoConfigDecisionReason`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigDecisionReason {
    Ok = 0,
    MissingYaml = 1,
    InvalidRevision = 2,
    Expired = 3,
    EngineNotRunning = 4,
}

/// Snapshot of provider lifecycle & path state exposed to Objective-C.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProviderStateSnapshot {
    pub lifecycle_generation: u64,
    pub path_generation: u64,
    pub tunnel_established: bool,
    pub stopping: bool,
    pub os_ipv6_enabled: bool,
    pub path_unsatisfied: bool,
}

/// Lifecycle transition event matching `DingoProviderLifecycleEvent` in `dingo_tunnel_control.h`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEvent {
    BeginStart = 1,
    ClearStaleRuntime = 2,
    MarkEstablished = 3,
    BeginStop = 4,
    MarkTerminating = 5,
}

impl LifecycleEvent {
    pub fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::BeginStart),
            2 => Some(Self::ClearStaleRuntime),
            3 => Some(Self::MarkEstablished),
            4 => Some(Self::BeginStop),
            5 => Some(Self::MarkTerminating),
            _ => None,
        }
    }
}

/// Decision returned by `ProviderPolicy::lifecycle`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LifecycleResult {
    pub lifecycle_generation: u64,
    pub accepted: bool,
    pub should_teardown: bool,
    pub should_cancel_tunnel: bool,
}

/// Action returned by the health-recovery / default-path / wake state machine.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryAction {
    pub kind: u32,
    pub lifecycle_generation: u64,
    pub path_generation: u64,
    pub probe_timeout_ms: i32,
    pub update_network_kind: bool,
    pub network_kind: i32,
    pub set_reasserting: bool,
    pub clear_reasserting: bool,
    pub release_memory: bool,
    pub evaluate_expiry: bool,
    pub notify_wake: bool,
    pub emit_trace: bool,
    pub trace_is_error: bool,
    pub trace_to_connecting: bool,
    pub trace_timeout_kind: u32,
    pub trace_error_kind: u32,
    pub trace_outcome: u32,
    pub cancel_error_code: i32,
}

impl RecoveryAction {
    fn ignore(lifecycle_generation: u64, path_generation: u64) -> Self {
        Self {
            kind: RecoveryActionKind::Ignore as u32,
            lifecycle_generation,
            path_generation,
            ..Self::default()
        }
    }
}

/// Decision returned on physical network interface changes (`nw_path_monitor`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhysicalPathDecision {
    pub update_network_kind: bool,
    pub effective_network_kind: i32,
    pub is_handoff: bool,
    pub close_all_tcp_flows: bool,
    pub notify_wake: bool,
}

/// Input to start-time configuration application policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartConfigInput {
    pub has_yaml: bool,
    pub revision: i64,
    pub expires_at_secs: i64,
    pub now_secs: i64,
    pub requested_ipv6: bool,
    pub requested_diagnostics: bool,
}

/// Decision returned by start-time configuration application policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartConfigDecision {
    pub allowed: bool,
    pub reason: u32,
    pub error_code: i32,
    pub error_kind: u32,
    pub effective_revision: i64,
    pub effective_expires_at_secs: i64,
    pub os_ipv6_enabled: bool,
    pub engine_ipv6_enabled: bool,
    pub diagnostics_enabled: bool,
}

/// Input to live reload configuration application policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadConfigInput {
    pub has_yaml: bool,
    pub engine_started: bool,
    pub check_runtime_ready: bool,
    pub revision: i64,
    pub expires_at_secs: i64,
    pub now_secs: i64,
    pub requested_ipv6: bool,
    pub requested_diagnostics: bool,
}

/// Decision returned by live reload configuration application policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadConfigDecision {
    pub allowed: bool,
    pub reason: u32,
    pub error_code: i32,
    pub error_kind: u32,
    pub set_reasserting: bool,
    pub engine_initial_ipv6: bool,
    pub diagnostics_enabled: bool,
    pub update_os_settings: bool,
    pub target_os_ipv6: bool,
}

/// Decision returned after `[engine reloadWithYAML:...]` finishes.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadEngineOutcome {
    pub continue_to_os_settings: bool,
    pub cancel_tunnel: bool,
    pub clear_reasserting: bool,
}

/// Decision returned after `setTunnelNetworkSettings:` completes or times out during reload.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadSettingsOutcome {
    pub apply_engine_ipv6: bool,
    pub engine_ipv6_value: bool,
    pub clear_reasserting: bool,
    pub emit_error_trace: bool,
    pub trace_timeout_kind: u32,
    pub trace_error_kind: u32,
    pub trace_outcome: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryTrigger {
    PathSatisfied,
    Wake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecoverySession {
    lifecycle_generation: u64,
    path_generation: u64,
    trigger: RecoveryTrigger,
    /// `0` = initial probe, `1` = confirmation probe after a single timeout.
    attempt: u8,
    awaiting_restart: bool,
}

#[derive(Debug)]
struct PolicyState {
    lifecycle_generation: u64,
    tunnel_established: bool,
    stopping: bool,
    os_ipv6_enabled: bool,
    path_generation: u64,
    path_unsatisfied: bool,
    last_physical_network_kind: i32,
    physical_path_unavailable: bool,
    active_recovery: Option<RecoverySession>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            lifecycle_generation: 0,
            tunnel_established: false,
            stopping: false,
            os_ipv6_enabled: false,
            path_generation: 0,
            path_unsatisfied: false,
            last_physical_network_kind: NETWORK_KIND_NONE,
            physical_path_unavailable: false,
            active_recovery: None,
        }
    }
}

impl PolicyState {
    fn is_current_recovery(&self, lifecycle_gen: u64, path_gen: u64) -> bool {
        self.tunnel_established
            && !self.stopping
            && !self.path_unsatisfied
            && self.lifecycle_generation == lifecycle_gen
            && self.path_generation == path_gen
    }

    fn reset_path_state(&mut self) {
        self.path_generation = self.path_generation.wrapping_add(1);
        self.last_physical_network_kind = NETWORK_KIND_NONE;
        self.physical_path_unavailable = false;
        self.path_unsatisfied = false;
        self.active_recovery = None;
    }

    fn mark_down(&mut self) {
        self.tunnel_established = false;
        self.stopping = true;
        self.os_ipv6_enabled = false;
        self.active_recovery = None;
    }
}

fn resolve_now_secs(now_secs: i64) -> i64 {
    if now_secs > 0 {
        return now_secs;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().min(i64::MAX as u64) as i64)
}

/// Thread-safe provider policy instance owned by one `DingoPacketTunnelProvider`.
#[derive(Debug, Default)]
pub struct ProviderPolicy {
    state: Mutex<PolicyState>,
}

impl ProviderPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> ProviderStateSnapshot {
        let Ok(st) = self.state.lock() else {
            return ProviderStateSnapshot::default();
        };
        ProviderStateSnapshot {
            lifecycle_generation: st.lifecycle_generation,
            path_generation: st.path_generation,
            tunnel_established: st.tunnel_established,
            stopping: st.stopping,
            os_ipv6_enabled: st.os_ipv6_enabled,
            path_unsatisfied: st.path_unsatisfied,
        }
    }

    /// Execute a lifecycle transition (`begin_start`, `clear_stale_runtime`, `mark_established`,
    /// `begin_stop`, or `mark_terminating`) atomically under the policy lock.
    pub fn lifecycle(
        &self,
        event: LifecycleEvent,
        expected_generation: u64,
        os_ipv6_enabled: bool,
    ) -> LifecycleResult {
        let Ok(mut st) = self.state.lock() else {
            return LifecycleResult::default();
        };
        match event {
            LifecycleEvent::BeginStart => {
                st.lifecycle_generation = st.lifecycle_generation.wrapping_add(1);
                st.stopping = false;
                st.active_recovery = None;
                LifecycleResult {
                    lifecycle_generation: st.lifecycle_generation,
                    accepted: true,
                    should_teardown: false,
                    should_cancel_tunnel: false,
                }
            }
            LifecycleEvent::ClearStaleRuntime => {
                st.os_ipv6_enabled = false;
                st.tunnel_established = false;
                st.active_recovery = None;
                LifecycleResult {
                    lifecycle_generation: st.lifecycle_generation,
                    accepted: true,
                    should_teardown: false,
                    should_cancel_tunnel: false,
                }
            }
            LifecycleEvent::MarkEstablished => {
                if st.stopping
                    || (expected_generation != 0 && st.lifecycle_generation != expected_generation)
                {
                    return LifecycleResult {
                        lifecycle_generation: st.lifecycle_generation,
                        accepted: false,
                        should_teardown: false,
                        should_cancel_tunnel: false,
                    };
                }
                st.tunnel_established = true;
                st.stopping = false;
                st.os_ipv6_enabled = os_ipv6_enabled;
                st.active_recovery = None;
                LifecycleResult {
                    lifecycle_generation: st.lifecycle_generation,
                    accepted: true,
                    should_teardown: false,
                    should_cancel_tunnel: false,
                }
            }
            LifecycleEvent::BeginStop => {
                st.lifecycle_generation = st.lifecycle_generation.wrapping_add(1);
                st.mark_down();
                LifecycleResult {
                    lifecycle_generation: st.lifecycle_generation,
                    accepted: true,
                    should_teardown: true,
                    should_cancel_tunnel: false,
                }
            }
            LifecycleEvent::MarkTerminating => {
                if expected_generation != 0 && st.lifecycle_generation != expected_generation {
                    return LifecycleResult {
                        lifecycle_generation: st.lifecycle_generation,
                        accepted: false,
                        should_teardown: false,
                        should_cancel_tunnel: false,
                    };
                }
                let already_stopping = st.stopping;
                st.mark_down();
                LifecycleResult {
                    lifecycle_generation: st.lifecycle_generation,
                    accepted: true,
                    should_teardown: true,
                    should_cancel_tunnel: !already_stopping,
                }
            }
        }
    }

    /// Begin a new tunnel start lifecycle generation.
    pub fn begin_start(&self) -> u64 {
        self.lifecycle(LifecycleEvent::BeginStart, 0, false)
            .lifecycle_generation
    }

    /// Clear established/IPv6 flags before creating a fresh engine for the active start generation.
    pub fn clear_stale_runtime(&self) {
        let _ = self.lifecycle(LifecycleEvent::ClearStaleRuntime, 0, false);
    }

    /// Transition to established once the engine has started, rejecting superseded starts.
    pub fn mark_established(&self, start_generation: u64, os_ipv6_enabled: bool) -> bool {
        self.lifecycle(
            LifecycleEvent::MarkEstablished,
            start_generation,
            os_ipv6_enabled,
        )
        .accepted
    }

    /// Begin an explicit stop (`stopTunnelWithReason:`), advancing the lifecycle generation.
    pub fn begin_stop(&self) -> u64 {
        self.lifecycle(LifecycleEvent::BeginStop, 0, false)
            .lifecycle_generation
    }

    /// Transition to terminating due to control-plane termination, expiry, or startup abort.
    /// When `expected_generation != 0`, a superseded startup generation is ignored.
    pub fn mark_terminating(&self, expected_generation: u64) -> LifecycleResult {
        self.lifecycle(LifecycleEvent::MarkTerminating, expected_generation, false)
    }

    /// Configure or tear down the default-path observer state.
    pub fn set_path_observer(&self, active: bool, initial_unsatisfied: bool) {
        if let Ok(mut st) = self.state.lock() {
            if active {
                st.path_unsatisfied = initial_unsatisfied;
            } else {
                st.reset_path_state();
            }
        }
    }

    /// Record a default-path KVO observation on the KVO callback thread.
    ///
    /// Returns `Some((lifecycle_generation, path_generation))` when the provider should
    /// dispatch work onto its serial control queue, or `None` when inactive or deduplicated
    /// (backpressure: repeated identical satisfied paths or repeated unsatisfied paths do not
    /// enqueue redundant control-queue work; newer path changes bump `path_generation` so any
    /// already-queued older work is skipped immediately).
    pub fn observe_default_path(
        &self,
        satisfied: bool,
        same_as_last_satisfied: bool,
    ) -> Option<(u64, u64)> {
        let Ok(mut st) = self.state.lock() else {
            return None;
        };
        if !st.tunnel_established || st.stopping {
            return None;
        }
        if satisfied {
            if same_as_last_satisfied {
                return None;
            }
        } else if st.path_unsatisfied {
            return None;
        }
        st.path_unsatisfied = !satisfied;
        st.path_generation = st.path_generation.wrapping_add(1);
        // Any in-flight recovery from an older path generation is now superseded.
        st.active_recovery = None;
        Some((st.lifecycle_generation, st.path_generation))
    }

    /// Begin processing a queued default-path change on the provider's serial control queue.
    pub fn begin_path_change(
        &self,
        lifecycle_gen: u64,
        path_gen: u64,
        satisfied: bool,
        engine_started: bool,
    ) -> RecoveryAction {
        let Ok(mut st) = self.state.lock() else {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        };
        if !st.tunnel_established
            || st.stopping
            || !engine_started
            || st.lifecycle_generation != lifecycle_gen
            || st.path_generation != path_gen
        {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        }

        if !satisfied {
            st.active_recovery = None;
            return RecoveryAction {
                kind: RecoveryActionKind::PathUnavailable as u32,
                lifecycle_generation: lifecycle_gen,
                path_generation: path_gen,
                update_network_kind: true,
                network_kind: NETWORK_KIND_NONE,
                set_reasserting: true,
                release_memory: true,
                ..RecoveryAction::default()
            };
        }

        if st.path_unsatisfied {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        }

        let restore_kind = if st.physical_path_unavailable {
            NETWORK_KIND_NONE
        } else {
            st.last_physical_network_kind
        };

        st.active_recovery = Some(RecoverySession {
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            trigger: RecoveryTrigger::PathSatisfied,
            attempt: 0,
            awaiting_restart: false,
        });

        RecoveryAction {
            kind: RecoveryActionKind::RunProbe as u32,
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            probe_timeout_ms: HEALTH_PROBE_TIMEOUT_MS,
            update_network_kind: restore_kind != NETWORK_KIND_NONE,
            network_kind: restore_kind,
            ..RecoveryAction::default()
        }
    }

    /// Process a physical network interface transition from `nw_path_monitor`.
    ///
    /// Preserves the last known physical interface across outages so returning to the same
    /// interface does not abort live TCP flows, while a real interface handoff (e.g. Wi-Fi to
    /// Cellular) closes stale TCP flows and wakes the control plane exactly once.
    pub fn on_physical_network(&self, satisfied: bool, kind: i32) -> PhysicalPathDecision {
        let Ok(mut st) = self.state.lock() else {
            return PhysicalPathDecision::default();
        };
        if !st.tunnel_established || st.stopping {
            return PhysicalPathDecision::default();
        }
        let unavailable = !satisfied || kind == NETWORK_KIND_NONE;
        let handoff = !unavailable
            && st.last_physical_network_kind != NETWORK_KIND_NONE
            && st.last_physical_network_kind != kind;
        st.physical_path_unavailable = unavailable;
        if !unavailable {
            st.last_physical_network_kind = kind;
        }
        let effective_kind = if unavailable || st.path_unsatisfied {
            NETWORK_KIND_NONE
        } else {
            kind
        };
        PhysicalPathDecision {
            update_network_kind: true,
            effective_network_kind: effective_kind,
            is_handoff: handoff,
            close_all_tcp_flows: handoff,
            notify_wake: handoff,
        }
    }

    /// Begin processing a device wake event on the provider's serial control queue.
    pub fn begin_wake(&self, engine_started: bool) -> RecoveryAction {
        let Ok(mut st) = self.state.lock() else {
            return RecoveryAction::ignore(0, 0);
        };
        if !st.tunnel_established || st.stopping || !engine_started {
            return RecoveryAction::ignore(st.lifecycle_generation, st.path_generation);
        }

        let lifecycle_gen = st.lifecycle_generation;
        let path_gen = st.path_generation;

        if st.path_unsatisfied {
            return RecoveryAction {
                kind: RecoveryActionKind::Ignore as u32,
                lifecycle_generation: lifecycle_gen,
                path_generation: path_gen,
                evaluate_expiry: true,
                notify_wake: true,
                ..RecoveryAction::default()
            };
        }

        st.active_recovery = Some(RecoverySession {
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            trigger: RecoveryTrigger::Wake,
            attempt: 0,
            awaiting_restart: false,
        });

        RecoveryAction {
            kind: RecoveryActionKind::RunProbe as u32,
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            probe_timeout_ms: HEALTH_PROBE_TIMEOUT_MS,
            evaluate_expiry: true,
            notify_wake: true,
            ..RecoveryAction::default()
        }
    }

    /// Advance the health-recovery state machine after a probe attempt finishes.
    ///
    /// Implements double-confirmation: a single probe timeout (`-2`) on attempt 0 triggers one
    /// confirmation probe before restarting the engine; a second timeout or any non-timeout
    /// probe failure transitions directly to `RestartEngine`. Any path or lifecycle generation
    /// change while the probe was running invalidates the result immediately (`Ignore`).
    pub fn on_health_probe_result(
        &self,
        lifecycle_gen: u64,
        path_gen: u64,
        probe_rc: i32,
    ) -> RecoveryAction {
        let Ok(mut st) = self.state.lock() else {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        };
        if !st.is_current_recovery(lifecycle_gen, path_gen) {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        }
        let Some(mut session) = st.active_recovery else {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        };
        if session.lifecycle_generation != lifecycle_gen
            || session.path_generation != path_gen
            || session.awaiting_restart
        {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        }

        if probe_rc == HEALTH_PROBE_OK {
            st.active_recovery = None;
            let notify_after = session.trigger == RecoveryTrigger::PathSatisfied;
            return RecoveryAction {
                kind: RecoveryActionKind::Healthy as u32,
                lifecycle_generation: lifecycle_gen,
                path_generation: path_gen,
                clear_reasserting: true,
                evaluate_expiry: notify_after,
                notify_wake: notify_after,
                ..RecoveryAction::default()
            };
        }

        if probe_rc == HEALTH_PROBE_TIMEOUT && session.attempt == 0 {
            session.attempt = 1;
            st.active_recovery = Some(session);
            return RecoveryAction {
                kind: RecoveryActionKind::RunProbe as u32,
                lifecycle_generation: lifecycle_gen,
                path_generation: path_gen,
                probe_timeout_ms: HEALTH_PROBE_TIMEOUT_MS,
                emit_trace: true,
                trace_is_error: false,
                trace_to_connecting: false,
                trace_timeout_kind: TimeoutKind::HealthProbe as u32,
                trace_error_kind: error_kind_code(Some(ControlErrorKind::Network)),
                trace_outcome: TraceOutcome::Timeout as u32,
                ..RecoveryAction::default()
            };
        }

        session.awaiting_restart = true;
        st.active_recovery = Some(session);
        let is_timeout = probe_rc == HEALTH_PROBE_TIMEOUT;
        RecoveryAction {
            kind: RecoveryActionKind::RestartEngine as u32,
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            set_reasserting: true,
            emit_trace: true,
            trace_is_error: true,
            trace_to_connecting: true,
            trace_timeout_kind: if is_timeout {
                TimeoutKind::HealthProbe as u32
            } else {
                TimeoutKind::None as u32
            },
            trace_error_kind: error_kind_code(Some(if is_timeout {
                ControlErrorKind::Network
            } else {
                ControlErrorKind::Engine
            })),
            trace_outcome: if is_timeout {
                TraceOutcome::Timeout as u32
            } else {
                TraceOutcome::Failed as u32
            },
            ..RecoveryAction::default()
        }
    }

    /// Complete the recovery state machine after `[engine restartCurrentConfigWithError:]` finishes.
    pub fn on_recovery_restart_result(
        &self,
        lifecycle_gen: u64,
        path_gen: u64,
        restart_ok: bool,
    ) -> RecoveryAction {
        let Ok(mut st) = self.state.lock() else {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        };
        let Some(session) = st.active_recovery.filter(|s| {
            s.awaiting_restart
                && s.lifecycle_generation == lifecycle_gen
                && s.path_generation == path_gen
        }) else {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        };
        st.active_recovery = None;

        if restart_ok {
            if !st.is_current_recovery(lifecycle_gen, path_gen) {
                return RecoveryAction::ignore(lifecycle_gen, path_gen);
            }
            let notify_after = session.trigger == RecoveryTrigger::PathSatisfied;
            return RecoveryAction {
                kind: RecoveryActionKind::Healthy as u32,
                lifecycle_generation: lifecycle_gen,
                path_generation: path_gen,
                clear_reasserting: true,
                evaluate_expiry: notify_after,
                notify_wake: notify_after,
                ..RecoveryAction::default()
            };
        }

        if st.stopping || st.lifecycle_generation != lifecycle_gen {
            return RecoveryAction::ignore(lifecycle_gen, path_gen);
        }

        st.mark_down();
        RecoveryAction {
            kind: RecoveryActionKind::CancelTunnel as u32,
            lifecycle_generation: lifecycle_gen,
            path_generation: path_gen,
            clear_reasserting: true,
            cancel_error_code: ERR_RECOVERY_FAILED,
            ..RecoveryAction::default()
        }
    }

    /// Evaluate start-time configuration application policy (non-empty YAML, expiry protection,
    /// revision normalization, IPv6 settings, and diagnostics permanently disabled on iOS).
    pub fn plan_start_config(input: StartConfigInput) -> StartConfigDecision {
        if !input.has_yaml {
            return StartConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::MissingYaml as u32,
                error_code: ERR_MISSING_CONFIG,
                error_kind: error_kind_code(Some(ControlErrorKind::Unconfigured)),
                ..StartConfigDecision::default()
            };
        }
        let now_secs = resolve_now_secs(input.now_secs);
        if input.expires_at_secs > 0 && input.expires_at_secs <= now_secs {
            return StartConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::Expired as u32,
                error_code: ERR_CONFIG_EXPIRED,
                error_kind: error_kind_code(Some(ControlErrorKind::Expired)),
                ..StartConfigDecision::default()
            };
        }

        // Remote diagnostics are permanently disabled on iOS regardless of caller input.
        let _ = input.requested_diagnostics;
        StartConfigDecision {
            allowed: true,
            reason: ConfigDecisionReason::Ok as u32,
            error_code: 0,
            error_kind: error_kind_code(None),
            effective_revision: if input.revision > 0 {
                input.revision
            } else {
                1
            },
            effective_expires_at_secs: input.expires_at_secs.max(0),
            os_ipv6_enabled: input.requested_ipv6,
            engine_ipv6_enabled: input.requested_ipv6,
            diagnostics_enabled: false,
        }
    }

    /// Evaluate live-reload configuration application policy, including expiry protection and
    /// two-phase IPv6 sequencing:
    /// - Turning IPv6 OFF -> ON keeps tun2socks AAAA disabled until OS IPv6 routes succeed.
    /// - Turning IPv6 ON -> OFF disables tun2socks AAAA before removing OS IPv6 routes.
    pub fn plan_reload_config(&self, input: ReloadConfigInput) -> ReloadConfigDecision {
        let (stopping, old_os_ipv6) = self
            .state
            .lock()
            .map_or((true, false), |st| (st.stopping, st.os_ipv6_enabled));

        if input.check_runtime_ready && (stopping || !input.engine_started) {
            return ReloadConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::EngineNotRunning as u32,
                error_code: ERR_ENGINE_NOT_RUNNING,
                error_kind: error_kind_code(Some(ControlErrorKind::Engine)),
                ..ReloadConfigDecision::default()
            };
        }
        if !input.has_yaml {
            return ReloadConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::MissingYaml as u32,
                error_code: 0,
                error_kind: error_kind_code(Some(ControlErrorKind::InvalidRequest)),
                ..ReloadConfigDecision::default()
            };
        }
        if input.revision <= 0 {
            return ReloadConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::InvalidRevision as u32,
                error_code: 0,
                error_kind: error_kind_code(Some(ControlErrorKind::InvalidRequest)),
                ..ReloadConfigDecision::default()
            };
        }
        let now_secs = resolve_now_secs(input.now_secs);
        if input.expires_at_secs > 0 && input.expires_at_secs <= now_secs {
            return ReloadConfigDecision {
                allowed: false,
                reason: ConfigDecisionReason::Expired as u32,
                error_code: ERR_CONFIG_EXPIRED,
                error_kind: error_kind_code(Some(ControlErrorKind::Expired)),
                ..ReloadConfigDecision::default()
            };
        }

        // Remote diagnostics are permanently disabled on iOS regardless of caller input.
        let _ = input.requested_diagnostics;
        let new_ipv6 = input.requested_ipv6;
        let engine_initial_ipv6 = new_ipv6 && old_os_ipv6;

        ReloadConfigDecision {
            allowed: true,
            reason: ConfigDecisionReason::Ok as u32,
            error_code: 0,
            error_kind: error_kind_code(None),
            set_reasserting: true,
            engine_initial_ipv6,
            diagnostics_enabled: false,
            update_os_settings: new_ipv6 != old_os_ipv6,
            target_os_ipv6: new_ipv6,
        }
    }

    /// Decide rollback vs. tunnel cancellation after `[engine reloadWithYAML:...]` finishes.
    pub fn finish_reload_engine(
        &self,
        reload_ok: bool,
        engine_still_running: bool,
        update_os_settings: bool,
    ) -> ReloadEngineOutcome {
        let Ok(mut st) = self.state.lock() else {
            return ReloadEngineOutcome::default();
        };
        if !reload_ok {
            if !engine_still_running {
                st.mark_down();
                return ReloadEngineOutcome {
                    continue_to_os_settings: false,
                    cancel_tunnel: true,
                    clear_reasserting: true,
                };
            }
            return ReloadEngineOutcome {
                continue_to_os_settings: false,
                cancel_tunnel: false,
                clear_reasserting: !st.path_unsatisfied,
            };
        }

        if update_os_settings {
            ReloadEngineOutcome {
                continue_to_os_settings: true,
                cancel_tunnel: false,
                clear_reasserting: false,
            }
        } else {
            ReloadEngineOutcome {
                continue_to_os_settings: false,
                cancel_tunnel: false,
                clear_reasserting: !st.path_unsatisfied,
            }
        }
    }

    /// Commit or roll back the OS IPv6 setting after `setTunnelNetworkSettings:` completes.
    pub fn finish_reload_settings(
        &self,
        settings_ok: bool,
        timed_out: bool,
        target_os_ipv6: bool,
    ) -> ReloadSettingsOutcome {
        let Ok(mut st) = self.state.lock() else {
            return ReloadSettingsOutcome::default();
        };
        let failed = !settings_ok || timed_out;
        let still_active = st.tunnel_established && !st.stopping;
        let clear_reasserting = still_active && !st.path_unsatisfied;

        if failed {
            return ReloadSettingsOutcome {
                apply_engine_ipv6: still_active && target_os_ipv6,
                engine_ipv6_value: false,
                clear_reasserting,
                emit_error_trace: true,
                trace_timeout_kind: if timed_out {
                    TimeoutKind::SettingsUpdate as u32
                } else {
                    TimeoutKind::None as u32
                },
                trace_error_kind: error_kind_code(Some(if timed_out {
                    ControlErrorKind::Network
                } else {
                    ControlErrorKind::Engine
                })),
                trace_outcome: if timed_out {
                    TraceOutcome::Timeout as u32
                } else {
                    TraceOutcome::Failed as u32
                },
            };
        }

        if still_active {
            st.os_ipv6_enabled = target_os_ipv6;
        }
        ReloadSettingsOutcome {
            apply_engine_ipv6: still_active && target_os_ipv6,
            engine_ipv6_value: true,
            clear_reasserting,
            emit_error_trace: false,
            trace_timeout_kind: TimeoutKind::None as u32,
            trace_error_kind: error_kind_code(None),
            trace_outcome: TraceOutcome::None as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn established_policy(os_ipv6: bool) -> (ProviderPolicy, u64) {
        let policy = ProviderPolicy::new();
        let life_gen = policy.begin_start();
        assert!(policy.mark_established(life_gen, os_ipv6));
        policy.set_path_observer(true, false);
        (policy, life_gen)
    }

    #[test]
    fn health_probe_double_confirmation_preserves_engine_on_single_timeout() {
        let (policy, life) = established_policy(false);
        let (obs_life, path_gen) = policy
            .observe_default_path(true, false)
            .expect("path change accepted");
        assert_eq!(obs_life, life);

        let a0 = policy.begin_path_change(life, path_gen, true, true);
        assert_eq!(a0.kind, RecoveryActionKind::RunProbe as u32);
        assert_eq!(a0.probe_timeout_ms, HEALTH_PROBE_TIMEOUT_MS);

        // First timeout -> confirm once before restarting.
        let a1 = policy.on_health_probe_result(life, path_gen, HEALTH_PROBE_TIMEOUT);
        assert_eq!(a1.kind, RecoveryActionKind::RunProbe as u32);
        assert!(a1.emit_trace);
        assert!(!a1.trace_is_error);
        assert_eq!(a1.trace_timeout_kind, TimeoutKind::HealthProbe as u32);
        assert_eq!(
            a1.trace_error_kind,
            error_kind_code(Some(ControlErrorKind::Network))
        );
        assert_eq!(a1.trace_outcome, TraceOutcome::Timeout as u32);

        // Second probe succeeds -> healthy, clears reasserting, notifies wake.
        let a2 = policy.on_health_probe_result(life, path_gen, HEALTH_PROBE_OK);
        assert_eq!(a2.kind, RecoveryActionKind::Healthy as u32);
        assert!(a2.clear_reasserting);
        assert!(a2.evaluate_expiry);
        assert!(a2.notify_wake);
    }

    #[test]
    fn health_probe_two_timeouts_restart_and_recover_or_cancel_on_failure() {
        let (policy, life) = established_policy(false);
        let (_, path_gen) = policy.observe_default_path(true, false).unwrap();
        assert_eq!(
            policy.begin_path_change(life, path_gen, true, true).kind,
            RecoveryActionKind::RunProbe as u32
        );
        assert_eq!(
            policy
                .on_health_probe_result(life, path_gen, HEALTH_PROBE_TIMEOUT)
                .kind,
            RecoveryActionKind::RunProbe as u32
        );
        let restart = policy.on_health_probe_result(life, path_gen, HEALTH_PROBE_TIMEOUT);
        assert_eq!(restart.kind, RecoveryActionKind::RestartEngine as u32);
        assert!(restart.set_reasserting);
        assert!(restart.emit_trace && restart.trace_is_error && restart.trace_to_connecting);
        assert_eq!(restart.trace_timeout_kind, TimeoutKind::HealthProbe as u32);
        assert_eq!(
            restart.trace_error_kind,
            error_kind_code(Some(ControlErrorKind::Network))
        );

        let recovered = policy.on_recovery_restart_result(life, path_gen, true);
        assert_eq!(recovered.kind, RecoveryActionKind::Healthy as u32);
        assert!(recovered.clear_reasserting && recovered.evaluate_expiry && recovered.notify_wake);

        // Hard probe error skips retry and fails closed when restart fails.
        let (_, path_gen2) = policy.observe_default_path(true, false).unwrap();
        assert_eq!(
            policy.begin_path_change(life, path_gen2, true, true).kind,
            RecoveryActionKind::RunProbe as u32
        );
        let hard = policy.on_health_probe_result(life, path_gen2, -1);
        assert_eq!(hard.kind, RecoveryActionKind::RestartEngine as u32);
        assert_eq!(hard.trace_timeout_kind, TimeoutKind::None as u32);
        assert_eq!(
            hard.trace_error_kind,
            error_kind_code(Some(ControlErrorKind::Engine))
        );
        assert_eq!(hard.trace_outcome, TraceOutcome::Failed as u32);

        let cancelled = policy.on_recovery_restart_result(life, path_gen2, false);
        assert_eq!(cancelled.kind, RecoveryActionKind::CancelTunnel as u32);
        assert_eq!(cancelled.cancel_error_code, ERR_RECOVERY_FAILED);
        assert!(cancelled.clear_reasserting);
        let snap = policy.snapshot();
        assert!(snap.stopping && !snap.tunnel_established);
    }

    #[test]
    fn path_and_lifecycle_generations_invalidate_stale_probes_and_coalesce_bursts() {
        let (policy, life) = established_policy(false);

        // Deduplicate repeated unsatisfied paths and identical satisfied paths.
        assert!(policy.observe_default_path(true, true).is_none());
        let (_, g1) = policy.observe_default_path(false, false).unwrap();
        assert!(policy.observe_default_path(false, false).is_none());

        // Rapid burst of path changes: older queued generations are skipped (backpressure).
        let (_, g2) = policy.observe_default_path(true, false).unwrap();
        let (_, g3) = policy.observe_default_path(true, false).unwrap();
        assert_eq!(
            policy.begin_path_change(life, g1, false, true).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert_eq!(
            policy.begin_path_change(life, g2, true, true).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert_eq!(
            policy.begin_path_change(life, g3, true, true).kind,
            RecoveryActionKind::RunProbe as u32
        );

        // Path loss during an in-flight failing probe discards the probe result without restart.
        let (_, g4) = policy.observe_default_path(false, false).unwrap();
        assert_eq!(
            policy.on_health_probe_result(life, g3, -1).kind,
            RecoveryActionKind::Ignore as u32
        );
        let unavail = policy.begin_path_change(life, g4, false, true);
        assert_eq!(unavail.kind, RecoveryActionKind::PathUnavailable as u32);
        assert!(unavail.set_reasserting && unavail.update_network_kind && unavail.release_memory);
        assert_eq!(unavail.network_kind, NETWORK_KIND_NONE);

        // Lifecycle stop invalidates in-flight recovery from previous lifecycle generation.
        let (_, g5) = policy.observe_default_path(true, false).unwrap();
        assert_eq!(
            policy.begin_path_change(life, g5, true, true).kind,
            RecoveryActionKind::RunProbe as u32
        );
        let stop_life = policy.begin_stop();
        assert!(stop_life > life);
        assert_eq!(
            policy.on_health_probe_result(life, g5, 0).kind,
            RecoveryActionKind::Ignore as u32
        );
    }

    #[test]
    fn late_probe_and_restart_results_preserve_the_new_paths_recovery() {
        let (policy, life) = established_policy(false);
        let (_, old) = policy.observe_default_path(true, false).unwrap();
        policy.begin_path_change(life, old, true, true);
        let (_, current) = policy.observe_default_path(true, false).unwrap();
        policy.begin_path_change(life, current, true, true);
        let late_probe = policy.on_health_probe_result(life, old, -1);
        assert_eq!(late_probe.kind, RecoveryActionKind::Ignore as u32);
        let restart = policy.on_health_probe_result(life, current, -1);
        assert_eq!(restart.kind, RecoveryActionKind::RestartEngine as u32);
        let late_restart = policy.on_recovery_restart_result(life, old, false);
        assert_eq!(late_restart.kind, RecoveryActionKind::Ignore as u32);
        let healthy = policy.on_recovery_restart_result(life, current, true);
        assert_eq!(healthy.kind, RecoveryActionKind::Healthy as u32);
    }

    #[test]
    fn physical_network_preserves_interface_across_outage_and_detects_real_handoff() {
        let (policy, life) = established_policy(false);

        // Initial Wi-Fi (1): not a handoff.
        let d1 = policy.on_physical_network(true, 1);
        assert!(d1.update_network_kind && d1.effective_network_kind == 1 && !d1.is_handoff);

        // Default path drops, physical drops, physical returns to Wi-Fi while default path still down.
        let (_, g_down) = policy.observe_default_path(false, false).unwrap();
        assert_eq!(
            policy.begin_path_change(life, g_down, false, true).kind,
            RecoveryActionKind::PathUnavailable as u32
        );
        let d2 = policy.on_physical_network(false, 0);
        assert_eq!(d2.effective_network_kind, NETWORK_KIND_NONE);
        assert!(!d2.is_handoff);
        let d3 = policy.on_physical_network(true, 1);
        assert_eq!(d3.effective_network_kind, NETWORK_KIND_NONE);
        assert!(!d3.is_handoff);

        // Default path comes back: restores Wi-Fi kind (1) and probes.
        let (_, g_up) = policy.observe_default_path(true, false).unwrap();
        let up = policy.begin_path_change(life, g_up, true, true);
        assert_eq!(up.kind, RecoveryActionKind::RunProbe as u32);
        assert!(up.update_network_kind && up.network_kind == 1);

        // Switch to Cellular (2): real handoff exactly once.
        let d4 = policy.on_physical_network(true, 2);
        assert!(d4.is_handoff && d4.close_all_tcp_flows && d4.notify_wake);
        assert_eq!(d4.effective_network_kind, 2);
        let d5 = policy.on_physical_network(true, 2);
        assert!(!d5.is_handoff && !d5.close_all_tcp_flows && !d5.notify_wake);
    }

    #[test]
    fn wake_notifies_control_even_when_path_unsatisfied_and_skips_duplicate_wake_after_probe() {
        let (policy, life) = established_policy(false);

        let w1 = policy.begin_wake(true);
        assert_eq!(w1.kind, RecoveryActionKind::RunProbe as u32);
        assert!(w1.evaluate_expiry && w1.notify_wake);
        let done = policy.on_health_probe_result(life, w1.path_generation, HEALTH_PROBE_OK);
        assert_eq!(done.kind, RecoveryActionKind::Healthy as u32);
        assert!(done.clear_reasserting);
        assert!(!done.evaluate_expiry && !done.notify_wake);

        // Path unsatisfied: wake still evaluates expiry & notifies control, but skips probe.
        policy.observe_default_path(false, false).unwrap();
        let w2 = policy.begin_wake(true);
        assert_eq!(w2.kind, RecoveryActionKind::Ignore as u32);
        assert!(w2.evaluate_expiry && w2.notify_wake);
    }

    #[test]
    fn start_and_reload_config_policy_enforces_expiry_diagnostics_off_and_two_phase_ipv6() {
        // Start policy: missing YAML & expired rejected; valid forces diagnostics=false.
        let missing = ProviderPolicy::plan_start_config(StartConfigInput {
            has_yaml: false,
            revision: 0,
            expires_at_secs: 2000,
            now_secs: 1000,
            requested_ipv6: false,
            requested_diagnostics: true,
        });
        assert!(!missing.allowed && missing.error_code == ERR_MISSING_CONFIG);

        let expired = ProviderPolicy::plan_start_config(StartConfigInput {
            has_yaml: true,
            revision: 5,
            expires_at_secs: 1000,
            now_secs: 1000,
            requested_ipv6: true,
            requested_diagnostics: true,
        });
        assert!(!expired.allowed && expired.error_code == ERR_CONFIG_EXPIRED);
        assert_eq!(
            expired.error_kind,
            error_kind_code(Some(ControlErrorKind::Expired))
        );

        let valid = ProviderPolicy::plan_start_config(StartConfigInput {
            has_yaml: true,
            revision: 0,
            expires_at_secs: 2000,
            now_secs: 1000,
            requested_ipv6: true,
            requested_diagnostics: true,
        });
        assert!(valid.allowed);
        assert_eq!(valid.effective_revision, 1);
        assert!(valid.os_ipv6_enabled && valid.engine_ipv6_enabled);
        assert!(!valid.diagnostics_enabled);

        // Reload policy: IPv6 OFF -> ON keeps engine AAAA off until OS settings succeed.
        let (policy, _) = established_policy(false);
        let expired_reload = policy.plan_reload_config(ReloadConfigInput {
            has_yaml: true,
            engine_started: true,
            check_runtime_ready: true,
            revision: 2,
            expires_at_secs: 1000,
            now_secs: 1000,
            requested_ipv6: true,
            requested_diagnostics: true,
        });
        assert!(!expired_reload.allowed && expired_reload.error_code == ERR_CONFIG_EXPIRED);

        let enable_v6 = policy.plan_reload_config(ReloadConfigInput {
            has_yaml: true,
            engine_started: true,
            check_runtime_ready: true,
            revision: 2,
            expires_at_secs: 2000,
            now_secs: 1000,
            requested_ipv6: true,
            requested_diagnostics: true,
        });
        assert!(enable_v6.allowed && enable_v6.set_reasserting);
        assert!(!enable_v6.engine_initial_ipv6);
        assert!(!enable_v6.diagnostics_enabled);
        assert!(enable_v6.update_os_settings && enable_v6.target_os_ipv6);

        let eng_ok = policy.finish_reload_engine(true, true, enable_v6.update_os_settings);
        assert!(eng_ok.continue_to_os_settings && !eng_ok.clear_reasserting);

        // Settings timeout keeps OS IPv6 disabled and forces engine IPv6 off.
        let settings_to = policy.finish_reload_settings(false, true, true);
        assert!(settings_to.apply_engine_ipv6 && !settings_to.engine_ipv6_value);
        assert!(settings_to.emit_error_trace && settings_to.clear_reasserting);
        assert_eq!(
            settings_to.trace_timeout_kind,
            TimeoutKind::SettingsUpdate as u32
        );
        assert_eq!(
            settings_to.trace_error_kind,
            error_kind_code(Some(ControlErrorKind::Network))
        );
        assert!(!policy.snapshot().os_ipv6_enabled);

        // Settings success commits OS IPv6 and enables engine AAAA.
        let settings_ok = policy.finish_reload_settings(true, false, true);
        assert!(settings_ok.apply_engine_ipv6 && settings_ok.engine_ipv6_value);
        assert!(!settings_ok.emit_error_trace && settings_ok.clear_reasserting);
        assert!(policy.snapshot().os_ipv6_enabled);

        // Reload policy: IPv6 ON -> OFF disables engine AAAA first, then updates OS settings.
        let disable_v6 = policy.plan_reload_config(ReloadConfigInput {
            has_yaml: true,
            engine_started: true,
            check_runtime_ready: true,
            revision: 3,
            expires_at_secs: 2000,
            now_secs: 1000,
            requested_ipv6: false,
            requested_diagnostics: false,
        });
        assert!(disable_v6.allowed && !disable_v6.engine_initial_ipv6);
        assert!(disable_v6.update_os_settings && !disable_v6.target_os_ipv6);
        let settings_off = policy.finish_reload_settings(true, false, false);
        assert!(!settings_off.apply_engine_ipv6 && !policy.snapshot().os_ipv6_enabled);

        // Reload failure with rollback keeps tunnel alive; fatal engine stop cancels tunnel.
        let rb = policy.finish_reload_engine(false, true, false);
        assert!(!rb.cancel_tunnel && rb.clear_reasserting);
        assert!(policy.snapshot().tunnel_established);

        let fatal = policy.finish_reload_engine(false, false, false);
        assert!(fatal.cancel_tunnel && fatal.clear_reasserting);
        assert!(policy.snapshot().stopping && !policy.snapshot().tunnel_established);
    }

    #[test]
    fn termination_guards_superseded_startup_and_duplicate_cancels() {
        let policy = ProviderPolicy::new();
        let g1 = policy.begin_start();
        let g2 = policy.begin_start();
        assert!(g2 > g1);

        // Stale g1 abort is ignored.
        let stale = policy.mark_terminating(g1);
        assert!(!stale.should_teardown && !stale.should_cancel_tunnel);

        // Active g2 abort tears down once; duplicate termination does not cancel twice.
        let first = policy.mark_terminating(g2);
        assert!(first.should_teardown && first.should_cancel_tunnel);
        let second = policy.mark_terminating(0);
        assert!(second.should_teardown && !second.should_cancel_tunnel);
    }
}
