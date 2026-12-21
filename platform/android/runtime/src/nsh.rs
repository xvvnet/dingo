//! NSH 0.10.0 setup for the UI process of the Android app.
//!
//! The NSH Java runtime (`com.longbridge.nsh.*`, compiled from the same crate version into the APK) creates the
//! engine in `Native.create`, which reads the UI sets registered here. The library is packaged as `libnsh.so`, so
//! the JNI exports of `nsh-platform-android` (`JNI_OnLoad`, `Java_com_longbridge_nsh_Native_*`) are the ones the
//! Java side binds. Only the UI process calls [`register`]; the `:vpn` process never starts NSH.

/// Registers `nsh/base` and the typed `dingo-native` module (`import { Dingo } from "dingo-native"`).
///
/// Idempotent. Call it on the UI process's `Native.init(.., vpnProcess = false)`, before the first `NshView`.
#[cfg(target_os = "android")]
pub fn register() {
    use ::nsh as nsh_platform_android;
    use std::sync::Once;
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        nsh_platform_android::set_ui_sets(vec![
            nsh_base::registry(),
            dingo_native::__nsh_native_module(),
        ]);
    });
}

/// Other targets have no NSH Android host; this keeps `cargo check` on the build machine meaningful.
#[cfg(not(target_os = "android"))]
pub fn register() {}
