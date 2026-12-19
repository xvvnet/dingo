//! Embedded iOS NSH 0.10.0 runtime staticlib for Dingo (`net.xvv.dingo.ios`).
//!
//! Links the real `nsh-platform-ios` 0.10.0 UIKit embed runtime (C ABI `nsh_*`)
//! together with `nsh/base` and the `dingo-native` Rust native module so the
//! production Dingo TSX bundle (`nsh/bundle.nshc`) runs inside the native Xcode
//! iOS host app without desktop updaters or production server defaults.

#[cfg(target_os = "ios")]
use std::sync::Once;

#[cfg(target_os = "ios")]
static REGISTER_UI_SETS: Once = Once::new();

/// Re-export `nsh_platform_ios::embed` so its `#[unsafe(no_mangle)]` `nsh_*`
/// C ABI symbols are retained in `libdingo_ios_runtime.a`.
#[cfg(target_os = "ios")]
pub use nsh_platform_ios::embed as _nsh_embed_exports;

/// Registers `nsh/base` and `dingo-native` UI sets into `nsh-platform-ios`.
///
/// Must be called on the main thread before creating the first `NshApp`.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn dingo_nsh_register_ui_sets() {
    REGISTER_UI_SETS.call_once(|| {
        nsh_platform_ios::set_ui_sets(vec![
            nsh_base::registry(),
            dingo_native::__nsh_native_module(),
        ]);
    });
}

/// Creates an NSH app view configured with generous standalone-class limits
/// (matching the native iOS app runner while keeping the host UIKit lifecycle
/// and scene delegate under Swift control).
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn dingo_nsh_app_create(
    frame: objc2_core_foundation::CGRect,
    trace: bool,
) -> *mut nsh_platform_ios::embed::NshApp {
    dingo_nsh_register_ui_sets();
    let app = nsh_platform_ios::embed::nsh_app_create(frame, trace);
    if !app.is_null() {
        // Ensure every embed C symbol we use from Swift stays reachable and give the
        // standalone iOS app ample JS heap/node budgets (512 MB heap, 4 MB stack,
        // 30s load, 5s call, 500k nodes).
        unsafe {
            nsh_platform_ios::embed::nsh_app_set_limits(app, 512, 4096, 30_000, 5_000, 500_000);
        }
    }
    app
}

// Keep a harmless placeholder symbol when checked on non-iOS host triples.
#[cfg(not(target_os = "ios"))]
#[unsafe(no_mangle)]
pub extern "C" fn dingo_nsh_register_ui_sets() {}
