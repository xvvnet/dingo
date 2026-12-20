//! When NSH 0.10.0 gets the app's update transport, and what it does before it knows the server.
//!
//! `nsh_core::runtime::set_updater_transport` counts only its first call, and NSH consults the
//! transport for every update request (`nsh-engine`'s `UpdaterHost::get`). The app installs it in
//! its `#[native_module]` entry, which the generated host runs when it builds the app's UI sets
//! (`ui_sets()`), before any script, hence before the first `checkForUpdate`. Everything is one
//! test because the transport is process-global.

#![cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]

#[test]
fn the_transport_is_installed_with_the_registry_and_fails_closed_until_the_server_is_known() {
    assert!(
        nsh_core::runtime::updater_transport().is_none(),
        "nothing else may install a transport first"
    );

    // What the host does when it builds the UI sets.
    let _registry = dingo_native::registry();
    let transport = nsh_core::runtime::updater_transport()
        .expect("building the app's registry installs the update transport");
    // Building it again does not matter: only the first call counts.
    let _again = dingo_native::registry();

    // Before the operator settings are loaded there is no way to tell "no server" from "not yet",
    // so nothing is fetched, and in particular nothing goes to the official feed instead.
    for url in [
        "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
        "https://dingo.example.com/v1/updates/latest.json",
    ] {
        let mut delivered = false;
        let err = transport(url, 0, &mut |_, _, _| {
            delivered = true;
            Ok(())
        })
        .unwrap_err();
        assert!(err.contains("server settings"), "{url}: {err}");
        assert!(!delivered);
    }
}
