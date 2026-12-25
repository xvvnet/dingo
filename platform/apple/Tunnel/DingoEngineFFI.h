#ifndef DINGO_ENGINE_FFI_H
#define DINGO_ENGINE_FFI_H

#include "meow_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Local C forward declarations for Dingo's diagnostics & local TCP/UDP flow
 * statistics overlay (`engine/diagnostics.rs` on macOS, `engine/ios/diagnostics_mobile.rs`
 * on iOS), compiled into `libmeow_core.a`.
 * Returned strings are freed with `meow_string_free`.
 */
void dingo_enable_diagnostics(int enabled);
char *dingo_recent_diagnostics(void);
char *dingo_recent_flows(void);

/**
 * Where the engine's next rule-set and geodata downloads come from (engine/patches/0008).
 * `source` is "dingo" (needs `server_url` and `token`) or "direct". Returns 0, or -1 with
 * `meow_core_last_error` set and no source selected. Downloads fail while there is none.
 */
int dingo_set_resource_source(const char *source, const char *server_url, const char *token);
void dingo_clear_resource_source(void);

#ifdef __cplusplus
}
#endif

#endif /* DINGO_ENGINE_FFI_H */
