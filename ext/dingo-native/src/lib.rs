//! Dingo NSH native module (`dingo-native`).
//!
//! Thin NSH wrapper over the NSH-free `dingo-core` crate, exporting `Dingo.request(json)` and
//! `Dingo.windows_update(action)` to TSX while re-exporting all core modules for desktop and
//! integration test backwards compatibility.

pub mod windows_update;

pub use dingo_core::{
    ProductInfo, api, config, coordination, device_info, host, i18n, operator, product_info,
    service, storage, telemetry, types, user_agent,
};

#[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
pub use dingo_core::update_proxy;

use std::path::PathBuf;
use std::sync::OnceLock;

use nsh_core::prelude::*;

use crate::operator::{OperatorManager, attach_server_meta};
use crate::types::Snapshot;

static MANAGER: OnceLock<OperatorManager> = OnceLock::new();

/// Initialize or retrieve the global `OperatorManager` on a background worker thread.
///
/// Must NOT be called on the UI/engine thread because initialization performs disk I/O and
/// Keychain lookups. The engine-thread `nsh_core::data_dir()` value is captured cheaply
/// on the engine thread first and passed in here.
fn global_manager_on_worker(nsh_data_dir: Option<PathBuf>) -> &'static OperatorManager {
    MANAGER.get_or_init(|| OperatorManager::new_default(nsh_data_dir))
}

/// Routes NSH's update checks and downloads (`dingo_core::update_proxy`): through the configured
/// Dingo server when there is one, and only to the official GitHub release otherwise. Nothing falls
/// back to the other source, and when the server settings are not loaded yet the request fails
/// rather than guess "no server". NSH still verifies the manifest signature, SHA-256 and package
/// itself. Desktop only: iOS updates through TestFlight.
///
/// NSH takes the first transport it is given (`set_updater_transport`) and consults it for every
/// update request. The generated host calls this `native` entry when it builds the UI sets of the
/// app, before any script runs, so it is in place before the first update check
/// (`tests/update_transport.rs`).
#[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
fn install_update_transport() {
    nsh_core::runtime::set_updater_transport(|url, from, sink| {
        let server = MANAGER
            .get()
            .ok_or_else(|| {
                "Dingo has not loaded its server settings yet; try the update again in a moment."
                    .to_owned()
            })?
            .update_server()?;
        dingo_core::update_proxy::fetch(server.as_deref(), url, from, sink)
    });
}

/// Register the `dingo-native` module exports for TSX (`import { Dingo } from "dingo-native"`).
#[native_module("dingo-native")]
fn native(registry: &mut Registry) {
    #[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
    install_update_transport();
    registry.module::<Dingo>();
}

/// Native Dingo control plane and platform tunnel bridge.
#[module]
pub struct Dingo;

#[module]
impl Dingo {
    /// Download a verified update, request its installation after confirmation, or clean up what
    /// was staged (Windows desktop only). Everything is fetched through the configured Dingo
    /// server, or the official release when none is configured, never both
    /// (`dingo_core::update_proxy`); installing fetches nothing.
    pub async fn windows_update(action: String) -> String {
        #[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
        {
            let nsh_data_dir = nsh_core::data_dir();
            blocking(move || {
                let server = global_manager_on_worker(nsh_data_dir).update_server();
                let feed = server.clone().and_then(|server| match server {
                    None => Ok(None),
                    Some(server) => update_proxy::manifest_url(&server)
                        .map(Some)
                        .ok_or_else(|| {
                            "The configured Dingo server cannot serve updates.".to_owned()
                        }),
                });
                let fetch = move |url: &str, from: u64, sink: windows_update::FetchSink<'_>| {
                    let server = server.clone()?;
                    update_proxy::fetch(server.as_deref(), url, from, sink)
                };
                let source = windows_update::Source {
                    feed,
                    fetch: &fetch,
                };
                crate::windows_update::request(&action, &source)
            })
            .await
            .unwrap_or_else(|_| r#"{"ok":false,"error":"Update worker stopped."}"#.to_owned())
        }
        #[cfg(any(target_arch = "wasm32", target_os = "ios", target_os = "android"))]
        {
            let _ = action;
            r#"{"ok":false,"error":"Desktop updates are not supported on this platform."}"#.to_owned()
        }
    }

    /// Execute a JSON request (`{"action": ...}`) and resolve with a JSON response.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and platform NetworkExtension/service
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords, raw YAML
    /// configurations, or raw diagnostic connection records to JavaScript.
    pub async fn request(payload: String) -> String {
        // Only resolve NSH's data_dir handle on the engine thread (no disk or Keychain I/O here).
        let nsh_data_dir = nsh_core::data_dir();

        #[cfg(not(target_arch = "wasm32"))]
        {
            let locale = crate::i18n::Locale::from_request_json(&payload);
            match blocking(move || {
                let manager = global_manager_on_worker(nsh_data_dir);
                manager.handle_request_json(&payload)
            })
            .await
            {
                Ok(json) => json,
                Err(_) => {
                    let meta = MANAGER
                        .get()
                        .map(OperatorManager::cached_server_meta)
                        .unwrap_or_default();
                    let snap = Snapshot::error_snapshot(
                        !meta.server_url.is_empty(),
                        "Dingo background worker task terminated unexpectedly.",
                    );
                    attach_server_meta(&snap.to_json_string(), &meta, locale)
                }
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let manager = global_manager_on_worker(nsh_data_dir);
            manager.handle_request_json(&payload)
        }
    }
}
