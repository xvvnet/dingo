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

/// Register the `dingo-native` module exports for TSX (`import { Dingo } from "dingo-native"`).
#[native_module("dingo-native")]
fn native(registry: &mut Registry) {
    registry.module::<Dingo>();
}

/// Native Dingo control plane and platform tunnel bridge.
#[module]
pub struct Dingo;

#[module]
impl Dingo {
    /// Download a verified update or request installation after confirmation (Windows desktop only).
    pub async fn windows_update(action: String) -> String {
        #[cfg(not(target_arch = "wasm32"))]
        {
            blocking(move || crate::windows_update::request(&action))
                .await
                .unwrap_or_else(|_| r#"{"ok":false,"error":"Update worker stopped."}"#.to_owned())
        }
        #[cfg(target_arch = "wasm32")]
        {
            crate::windows_update::request(&action)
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
