#ifndef DINGO_HOST_BRIDGE_H
#define DINGO_HOST_BRIDGE_H

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <stdbool.h>
#include <stdint.h>

#import "DingoSharedKeychain.h"

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// NSH 0.10.0 Embedded Runtime C ABI (exported by libdingo_ios_runtime.a)
// ---------------------------------------------------------------------------

typedef struct NshApp NshApp;

/// Registers `nsh/base` and `dingo-native` UI sets into `nsh-platform-ios`.
/// Must be called on the main thread BEFORE `nsh_app_create`.
void dingo_nsh_register_ui_sets(void);

/// Frees a string returned by `nsh_*` functions.
void nsh_string_free(char *_Nullable s);

/// Creates an NSH app view configured with standalone limits (no desktop updater).
NshApp *dingo_nsh_app_create(CGRect frame, bool trace);

/// The UIView owned by `app`.
UIView *nsh_app_view(NshApp *app);

/// Stops the app, removes its view and frees `app`.
void nsh_app_destroy(NshApp *_Nullable app);

/// Loads a release bytecode bundle (`bundle.nshc`) inside the app bundle.
/// Returns NULL on success, or an error string (freed via `nsh_string_free`).
char *_Nullable nsh_app_load_bundle(NshApp *app, const char *path);

/// Sets fatal JS/engine error handler on the main thread.
void nsh_app_set_error_handler(
    NshApp *app,
    void (*_Nullable handler)(void *_Nullable context, const char *message),
    void *_Nullable context,
    void (*_Nullable release)(void *_Nullable context)
);

/// Delivers an incoming deep link URL (`dingo://...`) to `UrlScheme.on("open")`.
/// Returns NULL on success, or an error string (freed via `nsh_string_free`).
char *_Nullable nsh_app_open_url(NshApp *app, const char *url);

/// Host status bar & supported orientation queries forwarded by RootViewController.
UIStatusBarStyle nsh_status_bar_style(void);
bool nsh_status_bar_hidden(void);
UIStatusBarAnimation nsh_status_bar_animation(void);
UIInterfaceOrientationMask nsh_supported_orientations(void);

// ---------------------------------------------------------------------------
// Dingo iOS Host Bridge C ABI (implemented in DingoHostBridge.m, called by Rust)
// ---------------------------------------------------------------------------

/**
 * Synchronous iOS host bridge called by `dingo-native` on a background worker thread.
 * Handles `status`, `connect`, `disconnect`, `reload` (via NETunnelProviderManager)
 * and `scanSetupLink` (via native on-demand camera QR scanner).
 *
 * Caller frees non-NULL return value with `dingo_host_free`.
 */
char *dingo_host_request(const char *json);

#ifdef __cplusplus
}
#endif

// ---------------------------------------------------------------------------
// ObjC <-> Swift QR Scanner Hook
// ---------------------------------------------------------------------------

typedef void (^DingoQRScanCompletion)(NSString *_Nullable link, NSString *_Nullable errorMessage);
typedef void (^DingoQRScanHandler)(DingoQRScanCompletion completion);

/**
 * Installs the Swift-backed QR scanner presentation handler invoked when
 * `dingo_host_request` receives `{"action":"scanSetupLink"}`.
 * Always invoked on the main queue.
 */
void DingoHostRegisterQRScanHandler(DingoQRScanHandler _Nullable handler);

/**
 * Notifies the host bridge of UIKit foreground / background transitions so
 * cached VPN status errors or pending transient UI state stay coherent.
 */
void DingoHostNotifyLifecycleEvent(BOOL isActive);

NS_ASSUME_NONNULL_END

#endif /* DINGO_HOST_BRIDGE_H */
