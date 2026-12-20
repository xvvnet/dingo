//! C ABI over [`ProviderPolicy`] for the iOS Packet Tunnel Provider.
//!
//! Kept in its own module (re-exported from the crate root) so host-side tests can link
//! the production policy symbols without pulling in the control-plane FFI.

use crate::provider_policy::{
    LifecycleEvent, LifecycleResult, PhysicalPathDecision, ProviderPolicy, ProviderStateSnapshot,
    RecoveryAction, ReloadConfigDecision, ReloadConfigInput, ReloadEngineOutcome,
    ReloadSettingsOutcome, StartConfigDecision, StartConfigInput,
};

/// Opaque C handle owning a [`ProviderPolicy`] state machine for one iOS Packet Tunnel Provider.
pub struct DingoProviderPolicy {
    inner: ProviderPolicy,
}

/// Create a provider policy handle (health-recovery state machine + config-apply policy).
#[unsafe(no_mangle)]
pub extern "C" fn dingo_provider_policy_create() -> *mut DingoProviderPolicy {
    Box::into_raw(Box::new(DingoProviderPolicy {
        inner: ProviderPolicy::new(),
    }))
}

/// Destroy a provider policy handle previously returned by `dingo_provider_policy_create`.
///
/// # Safety
/// `policy` must be NULL or an owned pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_destroy(policy: *mut DingoProviderPolicy) {
    if policy.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(policy) });
}

/// Read an atomic snapshot of provider lifecycle and path state.
///
/// # Safety
/// `policy` must be NULL or a valid pointer; `out_snapshot` must be NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_snapshot(
    policy: *const DingoProviderPolicy,
    out_snapshot: *mut ProviderStateSnapshot,
) -> bool {
    if policy.is_null() || out_snapshot.is_null() {
        return false;
    }
    let snap = unsafe { &*policy }.inner.snapshot();
    unsafe { *out_snapshot = snap };
    true
}

/// Advance provider lifecycle state (`DingoProviderLifecycleEvent`).
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_lifecycle(
    policy: *mut DingoProviderPolicy,
    event: u32,
    expected_generation: u64,
    os_ipv6_enabled: bool,
) -> LifecycleResult {
    if policy.is_null() {
        return LifecycleResult::default();
    }
    let Some(ev) = LifecycleEvent::from_u32(event) else {
        return LifecycleResult::default();
    };
    unsafe { &*policy }
        .inner
        .lifecycle(ev, expected_generation, os_ipv6_enabled)
}

/// Configure or reset default-path observer state.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_set_path_observer(
    policy: *mut DingoProviderPolicy,
    active: bool,
    initial_unsatisfied: bool,
) {
    if policy.is_null() {
        return;
    }
    unsafe { &*policy }
        .inner
        .set_path_observer(active, initial_unsatisfied);
}

/// Record a default-path KVO observation, deduplicating redundant events and advancing
/// `path_generation` to supersede older queued recovery work.
///
/// # Safety
/// `policy` must be NULL or a valid pointer; output pointers may be NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_observe_default_path(
    policy: *mut DingoProviderPolicy,
    satisfied: bool,
    same_as_last_satisfied: bool,
    out_lifecycle_generation: *mut u64,
    out_path_generation: *mut u64,
) -> bool {
    if policy.is_null() {
        return false;
    }
    let Some((life_gen, path_gen)) = unsafe { &*policy }
        .inner
        .observe_default_path(satisfied, same_as_last_satisfied)
    else {
        return false;
    };
    if !out_lifecycle_generation.is_null() {
        unsafe { *out_lifecycle_generation = life_gen };
    }
    if !out_path_generation.is_null() {
        unsafe { *out_path_generation = path_gen };
    }
    true
}

/// Begin processing a queued default-path change on the provider's serial control queue.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_begin_path_change(
    policy: *mut DingoProviderPolicy,
    lifecycle_generation: u64,
    path_generation: u64,
    satisfied: bool,
    engine_started: bool,
) -> RecoveryAction {
    if policy.is_null() {
        return RecoveryAction::default();
    }
    unsafe { &*policy }.inner.begin_path_change(
        lifecycle_generation,
        path_generation,
        satisfied,
        engine_started,
    )
}

/// Evaluate a physical network interface transition (`nw_path_monitor`).
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_on_physical_network(
    policy: *mut DingoProviderPolicy,
    satisfied: bool,
    network_kind: i32,
) -> PhysicalPathDecision {
    if policy.is_null() {
        return PhysicalPathDecision::default();
    }
    unsafe { &*policy }
        .inner
        .on_physical_network(satisfied, network_kind)
}

/// Begin processing a device wake event on the provider's serial control queue.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_begin_wake(
    policy: *mut DingoProviderPolicy,
    engine_started: bool,
) -> RecoveryAction {
    if policy.is_null() {
        return RecoveryAction::default();
    }
    unsafe { &*policy }.inner.begin_wake(engine_started)
}

/// Advance the health-recovery state machine with the outcome of an in-TUN health probe.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_on_health_probe_result(
    policy: *mut DingoProviderPolicy,
    lifecycle_generation: u64,
    path_generation: u64,
    probe_rc: i32,
) -> RecoveryAction {
    if policy.is_null() {
        return RecoveryAction::default();
    }
    unsafe { &*policy }.inner.on_health_probe_result(
        lifecycle_generation,
        path_generation,
        probe_rc,
    )
}

/// Complete the health-recovery state machine after an engine recovery restart attempt.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_on_recovery_restart_result(
    policy: *mut DingoProviderPolicy,
    lifecycle_generation: u64,
    path_generation: u64,
    restart_ok: bool,
) -> RecoveryAction {
    if policy.is_null() {
        return RecoveryAction::default();
    }
    unsafe { &*policy }.inner.on_recovery_restart_result(
        lifecycle_generation,
        path_generation,
        restart_ok,
    )
}

/// Evaluate start-time configuration application policy.
///
/// # Safety
/// `input` must be NULL or point to a valid [`StartConfigInput`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_plan_start_config(
    input: *const StartConfigInput,
) -> StartConfigDecision {
    if input.is_null() {
        return StartConfigDecision::default();
    }
    ProviderPolicy::plan_start_config(unsafe { *input })
}

/// Evaluate live-reload configuration application policy.
///
/// # Safety
/// `policy` and `input` must be NULL or valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_plan_reload_config(
    policy: *const DingoProviderPolicy,
    input: *const ReloadConfigInput,
) -> ReloadConfigDecision {
    if policy.is_null() || input.is_null() {
        return ReloadConfigDecision::default();
    }
    unsafe { &*policy }
        .inner
        .plan_reload_config(unsafe { *input })
}

/// Decide rollback vs. cancellation after an engine live reload finishes.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_finish_reload_engine(
    policy: *mut DingoProviderPolicy,
    reload_ok: bool,
    engine_still_running: bool,
    update_os_settings: bool,
) -> ReloadEngineOutcome {
    if policy.is_null() {
        return ReloadEngineOutcome::default();
    }
    unsafe { &*policy }.inner.finish_reload_engine(
        reload_ok,
        engine_still_running,
        update_os_settings,
    )
}

/// Commit or roll back OS IPv6 settings after `setTunnelNetworkSettings:` completes on reload.
///
/// # Safety
/// `policy` must be NULL or a valid pointer returned by `dingo_provider_policy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dingo_provider_policy_finish_reload_settings(
    policy: *mut DingoProviderPolicy,
    settings_ok: bool,
    timed_out: bool,
    target_os_ipv6: bool,
) -> ReloadSettingsOutcome {
    if policy.is_null() {
        return ReloadSettingsOutcome::default();
    }
    unsafe { &*policy }.inner.finish_reload_settings(
        settings_ok,
        timed_out,
        target_os_ipv6,
    )
}
