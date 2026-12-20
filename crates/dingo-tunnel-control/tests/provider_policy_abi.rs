use std::ptr;

use dingo_tunnel_control::provider_policy::{
    ConfigDecisionReason, ERR_CONFIG_EXPIRED, ERR_ENGINE_NOT_RUNNING, ERR_RECOVERY_FAILED,
    HEALTH_PROBE_OK, HEALTH_PROBE_TIMEOUT, HEALTH_PROBE_TIMEOUT_MS, LifecycleEvent,
    NETWORK_KIND_NONE, ProviderStateSnapshot, RecoveryActionKind, ReloadConfigInput,
    StartConfigInput, TimeoutKind, TraceOutcome,
};
use dingo_tunnel_control::{
    dingo_provider_policy_begin_path_change, dingo_provider_policy_begin_wake,
    dingo_provider_policy_create, dingo_provider_policy_destroy,
    dingo_provider_policy_finish_reload_engine, dingo_provider_policy_finish_reload_settings,
    dingo_provider_policy_lifecycle, dingo_provider_policy_observe_default_path,
    dingo_provider_policy_on_health_probe_result, dingo_provider_policy_on_physical_network,
    dingo_provider_policy_on_recovery_restart_result, dingo_provider_policy_plan_reload_config,
    dingo_provider_policy_plan_start_config, dingo_provider_policy_set_path_observer,
    dingo_provider_policy_snapshot,
};

#[test]
fn provider_policy_c_abi_handles_nulls_safely() {
    unsafe {
        dingo_provider_policy_destroy(ptr::null_mut());
        let mut snap = ProviderStateSnapshot::default();
        assert!(!dingo_provider_policy_snapshot(ptr::null(), &mut snap));
        assert!(!dingo_provider_policy_snapshot(ptr::null(), ptr::null_mut()));
        let life = dingo_provider_policy_lifecycle(
            ptr::null_mut(),
            LifecycleEvent::BeginStart as u32,
            0,
            false,
        );
        assert!(!life.accepted);
        dingo_provider_policy_set_path_observer(ptr::null_mut(), true, false);
        assert!(!dingo_provider_policy_observe_default_path(
            ptr::null_mut(),
            true,
            false,
            ptr::null_mut(),
            ptr::null_mut(),
        ));
        assert_eq!(
            dingo_provider_policy_begin_path_change(ptr::null_mut(), 1, 1, true, true).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert!(
            !dingo_provider_policy_on_physical_network(ptr::null_mut(), true, 1)
                .update_network_kind
        );
        assert_eq!(
            dingo_provider_policy_begin_wake(ptr::null_mut(), true).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert_eq!(
            dingo_provider_policy_on_health_probe_result(ptr::null_mut(), 1, 1, 0).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert_eq!(
            dingo_provider_policy_on_recovery_restart_result(ptr::null_mut(), 1, 1, true).kind,
            RecoveryActionKind::Ignore as u32
        );
        assert!(!dingo_provider_policy_plan_start_config(ptr::null()).allowed);
        assert!(!dingo_provider_policy_plan_reload_config(ptr::null(), ptr::null()).allowed);
        assert!(
            !dingo_provider_policy_finish_reload_engine(ptr::null_mut(), true, true, false)
                .cancel_tunnel
        );
        assert!(
            !dingo_provider_policy_finish_reload_settings(ptr::null_mut(), true, false, true)
                .apply_engine_ipv6
        );
    }
}

#[test]
fn provider_policy_c_abi_drives_recovery_and_config_lifecycle() {
    unsafe {
        let policy = dingo_provider_policy_create();
        assert!(!policy.is_null());

        let start_in = StartConfigInput {
            has_yaml: true,
            revision: 5,
            expires_at_secs: 2000,
            now_secs: 1000,
            requested_ipv6: false,
            requested_diagnostics: true,
        };
        let start_dec = dingo_provider_policy_plan_start_config(&start_in);
        assert!(start_dec.allowed);
        assert!(!start_dec.diagnostics_enabled);
        assert_eq!(start_dec.effective_revision, 5);

        let life_start = dingo_provider_policy_lifecycle(
            policy,
            LifecycleEvent::BeginStart as u32,
            0,
            false,
        );
        assert!(life_start.accepted && life_start.lifecycle_generation == 1);

        let est = dingo_provider_policy_lifecycle(
            policy,
            LifecycleEvent::MarkEstablished as u32,
            life_start.lifecycle_generation,
            start_dec.os_ipv6_enabled,
        );
        assert!(est.accepted);
        dingo_provider_policy_set_path_observer(policy, true, false);

        // Snapshot reflects established state.
        let mut snap = ProviderStateSnapshot::default();
        assert!(dingo_provider_policy_snapshot(policy, &mut snap));
        assert!(snap.tunnel_established && !snap.stopping && !snap.os_ipv6_enabled);

        // Physical Wi-Fi -> Cellular handoff.
        let wifi = dingo_provider_policy_on_physical_network(policy, true, 1);
        assert!(wifi.update_network_kind && wifi.effective_network_kind == 1 && !wifi.is_handoff);
        let cell = dingo_provider_policy_on_physical_network(policy, true, 2);
        assert!(cell.is_handoff && cell.close_all_tcp_flows && cell.notify_wake);

        // Default path drop -> unsatisfied, then restored -> double-confirmation timeout -> restart -> healthy.
        let mut life_gen = 0u64;
        let mut path_gen = 0u64;
        assert!(dingo_provider_policy_observe_default_path(
            policy,
            false,
            false,
            &mut life_gen,
            &mut path_gen,
        ));
        let down = dingo_provider_policy_begin_path_change(policy, life_gen, path_gen, false, true);
        assert_eq!(down.kind, RecoveryActionKind::PathUnavailable as u32);
        assert_eq!(down.network_kind, NETWORK_KIND_NONE);
        assert!(down.set_reasserting && down.release_memory);

        assert!(dingo_provider_policy_observe_default_path(
            policy,
            true,
            false,
            &mut life_gen,
            &mut path_gen,
        ));
        let probe1 =
            dingo_provider_policy_begin_path_change(policy, life_gen, path_gen, true, true);
        assert_eq!(probe1.kind, RecoveryActionKind::RunProbe as u32);
        assert_eq!(probe1.probe_timeout_ms, HEALTH_PROBE_TIMEOUT_MS);
        assert!(probe1.update_network_kind && probe1.network_kind == 2);

        let confirm = dingo_provider_policy_on_health_probe_result(
            policy,
            life_gen,
            path_gen,
            HEALTH_PROBE_TIMEOUT,
        );
        assert_eq!(confirm.kind, RecoveryActionKind::RunProbe as u32);
        assert!(confirm.emit_trace && !confirm.trace_is_error);
        assert_eq!(confirm.trace_timeout_kind, TimeoutKind::HealthProbe as u32);

        let restart = dingo_provider_policy_on_health_probe_result(
            policy,
            life_gen,
            path_gen,
            HEALTH_PROBE_TIMEOUT,
        );
        assert_eq!(restart.kind, RecoveryActionKind::RestartEngine as u32);
        assert!(restart.set_reasserting && restart.trace_is_error);

        let healthy =
            dingo_provider_policy_on_recovery_restart_result(policy, life_gen, path_gen, true);
        assert_eq!(healthy.kind, RecoveryActionKind::Healthy as u32);
        assert!(healthy.clear_reasserting && healthy.evaluate_expiry && healthy.notify_wake);

        // Reload policy: reject expired, accept two-phase IPv6 enable.
        let expired_reload = ReloadConfigInput {
            has_yaml: true,
            engine_started: true,
            check_runtime_ready: true,
            revision: 6,
            expires_at_secs: 999,
            now_secs: 1000,
            requested_ipv6: true,
            requested_diagnostics: true,
        };
        let exp_dec = dingo_provider_policy_plan_reload_config(policy, &expired_reload);
        assert!(!exp_dec.allowed);
        assert_eq!(exp_dec.reason, ConfigDecisionReason::Expired as u32);
        assert_eq!(exp_dec.error_code, ERR_CONFIG_EXPIRED);

        let v6_reload = ReloadConfigInput {
            expires_at_secs: 3000,
            ..expired_reload
        };
        let v6_dec = dingo_provider_policy_plan_reload_config(policy, &v6_reload);
        assert!(v6_dec.allowed && !v6_dec.engine_initial_ipv6 && v6_dec.update_os_settings);
        assert!(!v6_dec.diagnostics_enabled);

        let eng_out =
            dingo_provider_policy_finish_reload_engine(policy, true, true, v6_dec.update_os_settings);
        assert!(eng_out.continue_to_os_settings);
        let set_out =
            dingo_provider_policy_finish_reload_settings(policy, true, false, v6_dec.target_os_ipv6);
        assert!(set_out.apply_engine_ipv6 && set_out.engine_ipv6_value && set_out.clear_reasserting);

        // Wake probe failure followed by failed restart cancels tunnel.
        let wake = dingo_provider_policy_begin_wake(policy, true);
        assert_eq!(wake.kind, RecoveryActionKind::RunProbe as u32);
        assert!(wake.evaluate_expiry && wake.notify_wake);
        let fail_probe = dingo_provider_policy_on_health_probe_result(
            policy,
            wake.lifecycle_generation,
            wake.path_generation,
            -1,
        );
        assert_eq!(fail_probe.kind, RecoveryActionKind::RestartEngine as u32);
        assert_eq!(fail_probe.trace_outcome, TraceOutcome::Failed as u32);
        let cancel = dingo_provider_policy_on_recovery_restart_result(
            policy,
            wake.lifecycle_generation,
            wake.path_generation,
            false,
        );
        assert_eq!(cancel.kind, RecoveryActionKind::CancelTunnel as u32);
        assert_eq!(cancel.cancel_error_code, ERR_RECOVERY_FAILED);

        // Reload after tunnel stopped fails with EngineNotRunning.
        let after_stop = dingo_provider_policy_plan_reload_config(policy, &v6_reload);
        assert!(!after_stop.allowed);
        assert_eq!(after_stop.reason, ConfigDecisionReason::EngineNotRunning as u32);
        assert_eq!(after_stop.error_code, ERR_ENGINE_NOT_RUNNING);

        // Extra probe OK after stop is ignored.
        assert_eq!(
            dingo_provider_policy_on_health_probe_result(
                policy,
                wake.lifecycle_generation,
                wake.path_generation,
                HEALTH_PROBE_OK,
            )
            .kind,
            RecoveryActionKind::Ignore as u32
        );

        dingo_provider_policy_destroy(policy);
    }
}
