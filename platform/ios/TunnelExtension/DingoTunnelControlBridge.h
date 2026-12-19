#ifndef DINGO_TUNNEL_CONTROL_BRIDGE_H
#define DINGO_TUNNEL_CONTROL_BRIDGE_H

#if __has_include("dingo_tunnel_control.h")
#import "dingo_tunnel_control.h"
#elif __has_include("../../../crates/dingo-tunnel-control/include/dingo_tunnel_control.h")
#import "../../../crates/dingo-tunnel-control/include/dingo_tunnel_control.h"
#else

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DingoTunnelControl DingoTunnelControl;

typedef struct DingoTunnelEngineStats {
    uint8_t state;
    uint64_t uploaded;
    uint64_t downloaded;
    uint64_t connected_at_ms;
    uint64_t revision;
    uint64_t active_tcp;
} DingoTunnelEngineStats;

typedef struct DingoTunnelControlCallbacks {
    void *ctx;

    bool (*get_stats)(void *ctx, DingoTunnelEngineStats *out_stats);

    int32_t (*on_reload_config)(
        void *ctx,
        const char *yaml_utf8,
        uint64_t revision,
        uint64_t expires_at_secs,
        bool diagnostics,
        char *err_buf,
        size_t err_buf_len
    );

    bool (*on_renew_expiry)(
        void *ctx,
        uint64_t revision,
        uint64_t expires_at_secs
    );

    void (*on_terminate_tunnel)(
        void *ctx,
        uint32_t reason_code,
        const char *reason_utf8
    );
} DingoTunnelControlCallbacks;

typedef struct DingoTunnelControlConfig {
    const char *app_group_dir;
    const char *app_bundle_id;
    const char *default_server_url;
    const char *default_server_key;
    const char *product_version;
} DingoTunnelControlConfig;

typedef struct DingoTunnelStartConfig {
    char *yaml;
    uint64_t revision;
    uint64_t expires_at_secs;
    bool diagnostics;
    char *error;
} DingoTunnelStartConfig;

DingoTunnelControl *dingo_tunnel_control_create(
    const DingoTunnelControlConfig *config,
    const DingoTunnelControlCallbacks *callbacks
);

DingoTunnelStartConfig *dingo_tunnel_control_prepare_start_config(
    DingoTunnelControl *handle,
    bool force_refresh
);

void dingo_tunnel_control_free_start_config(DingoTunnelStartConfig *cfg);

int32_t dingo_tunnel_control_start(
    DingoTunnelControl *handle,
    uint64_t active_revision,
    uint64_t active_expires_at_secs
);

void dingo_tunnel_control_notify_wake(DingoTunnelControl *handle);

char *dingo_tunnel_control_sync_now(DingoTunnelControl *handle);

void dingo_tunnel_control_stop(DingoTunnelControl *handle);

void dingo_tunnel_control_destroy(DingoTunnelControl *handle);

void dingo_tunnel_control_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif /* __has_include */

#endif /* DINGO_TUNNEL_CONTROL_BRIDGE_H */
