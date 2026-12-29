#ifndef DINGO_TUNNEL_CONTROL_H
#define DINGO_TUNNEL_CONTROL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DingoTunnelControl DingoTunnelControl;

/**
 * Snapshot of current engine stats returned by the PacketTunnelProvider to Rust
 * when Rust polls for heartbeat / aggregate traffic reporting.
 *
 * `state`: 0 = disconnected, 1 = connecting, 2 = connected, 3 = disconnecting, 4 = error
 */
typedef struct DingoTunnelEngineStats {
    uint8_t state;
    uint64_t uploaded;
    uint64_t downloaded;
    uint64_t connected_at_ms;
    uint64_t revision;
    uint64_t active_tcp;
    uint64_t session_epoch;
} DingoTunnelEngineStats;

/** Stable control-plane termination/error classifications shared by Rust and Objective-C. */
typedef enum DingoTunnelErrorKind {
    DINGO_TUNNEL_ERROR_NONE = 0,
    DINGO_TUNNEL_ERROR_INVALID_REQUEST = 1,
    DINGO_TUNNEL_ERROR_UNCONFIGURED = 2,
    DINGO_TUNNEL_ERROR_UNAUTHORIZED = 3,
    DINGO_TUNNEL_ERROR_REVOKED = 4,
    DINGO_TUNNEL_ERROR_EXPIRED = 5,
    DINGO_TUNNEL_ERROR_STALE_SESSION = 6,
    DINGO_TUNNEL_ERROR_CANCELLED = 7,
    DINGO_TUNNEL_ERROR_NETWORK = 8,
    DINGO_TUNNEL_ERROR_SERVER = 9,
    DINGO_TUNNEL_ERROR_ENGINE = 10,
    DINGO_TUNNEL_ERROR_INTERNAL = 11,
} DingoTunnelErrorKind;

/**
 * Callbacks invoked by `DingoTunnelControl` on background worker threads.
 * The provider MUST ensure thread safety (e.g., dispatch to its serial `_controlQueue`).
 */
typedef struct DingoTunnelControlCallbacks {
    void *ctx;

    /**
     * Read current engine stats synchronously (fast, non-blocking).
     * Return true if populated, false if engine unavailable.
     */
    bool (*get_stats)(void *ctx, DingoTunnelEngineStats *out_stats);

    /**
     * Apply a freshly verified signed YAML configuration (live reload).
     * `yaml_utf8` is NUL-terminated UTF-8.
     * Return 0 on success; non-zero on failure (optionally write UTF-8 reason into `err_buf`).
     */
    int32_t (*on_reload_config)(
        void *ctx,
        const char *yaml_utf8,
        uint64_t revision,
        uint64_t expires_at_secs,
        bool diagnostics,
        char *err_buf,
        size_t err_buf_len
    );

    /**
     * Renew expiry deadline on the running engine for a matching revision (no YAML change).
     * Return true if accepted.
     */
    bool (*on_renew_expiry)(
        void *ctx,
        uint64_t revision,
        uint64_t expires_at_secs
    );

    /**
     * Stop & cancel the active tunnel immediately (called on session revocation,
     * logout/server-switch detected in shared state, or unrenewable config expiry).
     * `reason_code`: 1 = revoked, 2 = expired, 3 = logged_out_or_switched
     * `reason_utf8`: NUL-terminated user-facing message.
     *
     * MUST return promptly without synchronously calling `dingo_tunnel_control_stop`
     * from inside this callback.
     */
    void (*on_terminate_tunnel)(
        void *ctx,
        uint32_t reason_code,
        const char *reason_utf8
    );
    /** Private engine JSON page. Return bytes written, or zero on stale epoch/unavailable. */
    size_t (*control_snapshot)(void *ctx, uint64_t epoch, bool live, uint8_t *out, size_t capacity);
    /**
     * Use this source for the engine's next rule-set and geodata downloads. `source` is "dingo"
     * or "direct"; `server_url` and `token` are NULL for "direct". The strings are valid during
     * the call only and must not be logged or stored. Return false if the engine rejects them.
     */
    bool (*on_resource_source)(
        void *ctx,
        const char *source,
        const char *server_url,
        const char *token
    );
    /** Transfer one retained context reference on successful create. Released after all workers. */
    void (*release_ctx)(void *ctx);
    /**
     * Run one fixed diagnostic. `request_json` (not NUL-terminated) is
     * {"id","revision","kind","node"?} with kind health|node|all|dns|current|download; `node`
     * only for "node". Write {"id","results":[...]} or {"error":"<reason>"} to `out` and return
     * the bytes written, or zero on a stale epoch. Each result is {node?, group?, protocol?,
     * ok, latencyMs?, checkedAt, bytes?, durationMs?, reason?} with times in milliseconds.
     * Reasons: unsupported, busy, timeout, revision, inactive, unknownNode, failed.
     *
     * Called on a dedicated thread and may block: at most 55 s for "all", 40 s for
     * "download", 15 s for "node" and "dns", 7 s otherwise. MUST NOT hold a lock that
     * get_stats, reload or stop need. NULL if the provider cannot probe.
     */
    size_t (*control_probe)(
        void *ctx,
        uint64_t epoch,
        const uint8_t *request_json,
        size_t request_len,
        uint8_t *out,
        size_t capacity
    );
} DingoTunnelControlCallbacks;

/**
 * Configuration passed when creating a `DingoTunnelControl` instance in `startTunnelWithOptions:`.
 */
typedef struct DingoTunnelControlConfig {
    /** Shared App Group container directory path (UTF-8, NUL-terminated). Required. */
    const char *app_group_dir;
    /** Shared canonical app bundle ID (e.g. "net.xvv.dingo.ios"). If NULL, derived automatically. */
    const char *app_bundle_id;
    /** Optional embedded default server URL (from Info.plist DingoServerURL). May be NULL. */
    const char *default_server_url;
    /** Optional embedded default server key (from Info.plist DingoServerKey). May be NULL. */
    const char *default_server_key;
    /** Optional app version string for User-Agent (e.g. "1.6.1"). May be NULL. */
    const char *product_version;
} DingoTunnelControlConfig;

/**
 * Startup configuration loaded/verified for `startTunnelWithOptions:` when started from iOS Settings
 * or On-Demand (where `options` may not carry inline YAML) OR to verify against shared Keychain.
 */
typedef struct DingoTunnelStartConfig {
    char *yaml;            /* Heap-allocated UTF-8 YAML (freed via dingo_tunnel_control_free_start_config) */
    uint64_t revision;
    uint64_t expires_at_secs;
    bool diagnostics;
    char *error;           /* Non-NULL if load/verify failed */
} DingoTunnelStartConfig;

/**
 * Create a control-plane handle for one tunnel session.
 * Does NOT start network workers until `dingo_tunnel_control_start` is called.
 * Returns NULL on invalid config.
 */
DingoTunnelControl *dingo_tunnel_control_create(
    const DingoTunnelControlConfig *config,
    const DingoTunnelControlCallbacks *callbacks
);

/**
 * Load and strictly verify a fresh/cached signed configuration from shared Keychain + App Group
 * (attempting an HTTPS refresh if needed or if cached config is missing/nearing expiry).
 * Safe to call BEFORE starting the tunnel engine (e.g. in `startTunnelWithOptions:` when started
 * from iOS VPN Settings with empty `options`, or to ensure fresh config).
 *
 * Always free the returned struct with `dingo_tunnel_control_free_start_config`.
 */
DingoTunnelStartConfig *dingo_tunnel_control_prepare_start_config(
    DingoTunnelControl *handle,
    bool force_refresh
);

void dingo_tunnel_control_free_start_config(DingoTunnelStartConfig *cfg);

/**
 * Read this device's engine resource source and login token from shared storage and pass them to
 * `on_resource_source`. Call before validating or starting a configuration; the running session
 * passes later changes by itself. Returns false when signed out or rejected.
 */
bool dingo_tunnel_control_apply_resource_source(DingoTunnelControl *handle);

/**
 * Start background management for an active tunnel session:
 * - Acquires the cross-process WebSocket ownership lease (so the iOS app pauses its WS while tunnel is up).
 * - Starts the authenticated `/v1/events` WebSocket worker (push config updates, revocation, heartbeats, active flow watches).
 * - Uploads bounded ended samples to the signed-in instance via POST /v1/diagnostics.
 * - Starts periodic config refresh, expiry enforcement, shared session/logout watcher, and aggregate
 *   traffic reporting (`POST /v1/reports` + local 35-day `hours` persistence).
 *
 * Returns 0 on success, non-zero on error.
 */
int32_t dingo_tunnel_control_start(
    DingoTunnelControl *handle,
    uint64_t active_revision,
    uint64_t active_expires_at_secs
);

/**
 * Notify control plane of wake / network path change so it immediately checks expiry,
 * session state, and reconnects/syncs if needed.
 */
void dingo_tunnel_control_notify_wake(DingoTunnelControl *handle);

/**
 * Notify control plane of an explicit refresh request (e.g., from app IPC `sync` or `status`).
 * Returns a heap-allocated JSON status object `{"ok":true,"revision":...,"expiresAt":...}` or
 * `{"ok":false,"error":"..."}`. Caller frees with `dingo_tunnel_control_free_string`.
 */
char *dingo_tunnel_control_sync_now(DingoTunnelControl *handle);

/** Perform sync with request correlation and last-observed session epoch validation. */
char *dingo_tunnel_control_sync_now_with_context(
    DingoTunnelControl *handle,
    uint64_t request_id,
    uint64_t session_epoch
);

/** Return the current structured control-plane status without triggering a sync. */
char *dingo_tunnel_control_status(
    DingoTunnelControl *handle,
    uint64_t request_id
);

/**
 * Stop background workers cleanly, finalize and best-effort flush aggregate traffic reports,
 * release the cross-process WebSocket ownership lease, and wait (bounded <= 2.5s) for teardown.
 * Safe to call multiple times.
 */
void dingo_tunnel_control_stop(DingoTunnelControl *handle);

/**
 * Destroy the handle (calls stop if still running).
 */
void dingo_tunnel_control_destroy(DingoTunnelControl *handle);

void dingo_tunnel_control_free_string(char *s);

/* =========================================================================
 * iOS Packet Tunnel Provider Policy C ABI (Health Recovery & Config Apply)
 * ========================================================================= */

typedef struct DingoProviderPolicy DingoProviderPolicy;

typedef enum DingoProviderLifecycleEvent {
    DINGO_PROVIDER_LIFECYCLE_BEGIN_START = 1,
    DINGO_PROVIDER_LIFECYCLE_CLEAR_STALE_RUNTIME = 2,
    DINGO_PROVIDER_LIFECYCLE_MARK_ESTABLISHED = 3,
    DINGO_PROVIDER_LIFECYCLE_BEGIN_STOP = 4,
    DINGO_PROVIDER_LIFECYCLE_MARK_TERMINATING = 5,
} DingoProviderLifecycleEvent;

typedef enum DingoProviderRecoveryActionKind {
    DINGO_PROVIDER_RECOVERY_IGNORE = 0,
    DINGO_PROVIDER_RECOVERY_PATH_UNAVAILABLE = 1,
    DINGO_PROVIDER_RECOVERY_RUN_PROBE = 2,
    DINGO_PROVIDER_RECOVERY_RESTART_ENGINE = 3,
    DINGO_PROVIDER_RECOVERY_HEALTHY = 4,
    DINGO_PROVIDER_RECOVERY_CANCEL_TUNNEL = 5,
} DingoProviderRecoveryActionKind;

typedef enum DingoProviderTimeoutKind {
    DINGO_PROVIDER_TIMEOUT_NONE = 0,
    DINGO_PROVIDER_TIMEOUT_HEALTH_PROBE = 1,
    DINGO_PROVIDER_TIMEOUT_SETTINGS_UPDATE = 2,
} DingoProviderTimeoutKind;

typedef enum DingoProviderTraceOutcome {
    DINGO_PROVIDER_TRACE_NONE = 0,
    DINGO_PROVIDER_TRACE_TIMEOUT = 1,
    DINGO_PROVIDER_TRACE_FAILED = 2,
} DingoProviderTraceOutcome;

typedef enum DingoConfigDecisionReason {
    DINGO_CONFIG_DECISION_OK = 0,
    DINGO_CONFIG_DECISION_MISSING_YAML = 1,
    DINGO_CONFIG_DECISION_INVALID_REVISION = 2,
    DINGO_CONFIG_DECISION_EXPIRED = 3,
    DINGO_CONFIG_DECISION_ENGINE_NOT_RUNNING = 4,
} DingoConfigDecisionReason;

typedef struct DingoProviderStateSnapshot {
    uint64_t lifecycle_generation;
    uint64_t path_generation;
    bool tunnel_established;
    bool stopping;
    bool os_ipv6_enabled;
    bool path_unsatisfied;
} DingoProviderStateSnapshot;

typedef struct DingoProviderLifecycleResult {
    uint64_t lifecycle_generation;
    bool accepted;
    bool should_teardown;
    bool should_cancel_tunnel;
} DingoProviderLifecycleResult;

typedef struct DingoProviderRecoveryAction {
    uint32_t kind;
    uint64_t lifecycle_generation;
    uint64_t path_generation;
    int32_t probe_timeout_ms;
    bool update_network_kind;
    int32_t network_kind;
    bool set_reasserting;
    bool clear_reasserting;
    bool release_memory;
    bool evaluate_expiry;
    bool notify_wake;
    bool emit_trace;
    bool trace_is_error;
    bool trace_to_connecting;
    uint32_t trace_timeout_kind;
    uint32_t trace_error_kind;
    uint32_t trace_outcome;
    int32_t cancel_error_code;
} DingoProviderRecoveryAction;

typedef struct DingoProviderPhysicalPathDecision {
    bool update_network_kind;
    int32_t effective_network_kind;
    bool is_handoff;
    bool close_all_tcp_flows;
    bool notify_wake;
} DingoProviderPhysicalPathDecision;

typedef struct DingoProviderStartConfigInput {
    bool has_yaml;
    int64_t revision;
    int64_t expires_at_secs;
    int64_t now_secs;
    bool requested_ipv6;
    bool requested_diagnostics;
} DingoProviderStartConfigInput;

typedef struct DingoProviderStartConfigDecision {
    bool allowed;
    uint32_t reason;
    int32_t error_code;
    uint32_t error_kind;
    int64_t effective_revision;
    int64_t effective_expires_at_secs;
    bool os_ipv6_enabled;
    bool engine_ipv6_enabled;
    bool diagnostics_enabled;
} DingoProviderStartConfigDecision;

typedef struct DingoProviderReloadConfigInput {
    bool has_yaml;
    bool engine_started;
    bool check_runtime_ready;
    int64_t revision;
    int64_t expires_at_secs;
    int64_t now_secs;
    bool requested_ipv6;
    bool requested_diagnostics;
} DingoProviderReloadConfigInput;

typedef struct DingoProviderReloadConfigDecision {
    bool allowed;
    uint32_t reason;
    int32_t error_code;
    uint32_t error_kind;
    bool set_reasserting;
    bool engine_initial_ipv6;
    bool diagnostics_enabled;
    bool update_os_settings;
    bool target_os_ipv6;
} DingoProviderReloadConfigDecision;

typedef struct DingoProviderReloadEngineOutcome {
    bool continue_to_os_settings;
    bool cancel_tunnel;
    bool clear_reasserting;
} DingoProviderReloadEngineOutcome;

typedef struct DingoProviderReloadSettingsOutcome {
    bool apply_engine_ipv6;
    bool engine_ipv6_value;
    bool clear_reasserting;
    bool emit_error_trace;
    uint32_t trace_timeout_kind;
    uint32_t trace_error_kind;
    uint32_t trace_outcome;
} DingoProviderReloadSettingsOutcome;

DingoProviderPolicy *dingo_provider_policy_create(void);

void dingo_provider_policy_destroy(DingoProviderPolicy *policy);

bool dingo_provider_policy_snapshot(
    const DingoProviderPolicy *policy,
    DingoProviderStateSnapshot *out_snapshot
);

DingoProviderLifecycleResult dingo_provider_policy_lifecycle(
    DingoProviderPolicy *policy,
    uint32_t event,
    uint64_t expected_generation,
    bool os_ipv6_enabled
);

void dingo_provider_policy_set_path_observer(
    DingoProviderPolicy *policy,
    bool active,
    bool initial_unsatisfied
);

bool dingo_provider_policy_observe_default_path(
    DingoProviderPolicy *policy,
    bool satisfied,
    bool same_as_last_satisfied,
    uint64_t *out_lifecycle_generation,
    uint64_t *out_path_generation
);

DingoProviderRecoveryAction dingo_provider_policy_begin_path_change(
    DingoProviderPolicy *policy,
    uint64_t lifecycle_generation,
    uint64_t path_generation,
    bool satisfied,
    bool engine_started
);

DingoProviderPhysicalPathDecision dingo_provider_policy_on_physical_network(
    DingoProviderPolicy *policy,
    bool satisfied,
    int32_t network_kind
);

DingoProviderRecoveryAction dingo_provider_policy_begin_wake(
    DingoProviderPolicy *policy,
    bool engine_started
);

DingoProviderRecoveryAction dingo_provider_policy_on_health_probe_result(
    DingoProviderPolicy *policy,
    uint64_t lifecycle_generation,
    uint64_t path_generation,
    int32_t probe_rc
);

DingoProviderRecoveryAction dingo_provider_policy_on_recovery_restart_result(
    DingoProviderPolicy *policy,
    uint64_t lifecycle_generation,
    uint64_t path_generation,
    bool restart_ok
);

DingoProviderStartConfigDecision dingo_provider_policy_plan_start_config(
    const DingoProviderStartConfigInput *input
);

DingoProviderReloadConfigDecision dingo_provider_policy_plan_reload_config(
    const DingoProviderPolicy *policy,
    const DingoProviderReloadConfigInput *input
);

DingoProviderReloadEngineOutcome dingo_provider_policy_finish_reload_engine(
    DingoProviderPolicy *policy,
    bool reload_ok,
    bool engine_still_running,
    bool update_os_settings
);

DingoProviderReloadSettingsOutcome dingo_provider_policy_finish_reload_settings(
    DingoProviderPolicy *policy,
    bool settings_ok,
    bool timed_out,
    bool target_os_ipv6
);

#ifdef __cplusplus
}
#endif

#endif /* DINGO_TUNNEL_CONTROL_H */
