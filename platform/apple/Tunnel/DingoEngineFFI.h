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

#ifdef __cplusplus
}
#endif

#endif /* DINGO_ENGINE_FFI_H */
