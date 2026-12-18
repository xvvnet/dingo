//! Dingo NSH native module (`dingo-native`).
//!
//! Exports `Dingo.request(json: string): Promise<string>` to TSX, bridging
//! cloud-managed account auth, signed Ed25519 config sync, Keychain device
//! credentials, opt-in aggregate traffic reporting, opt-in session TCP diagnostics,
//! and macOS Network Extension tunnel control via `platform/macos/DingoHost.m`.

pub mod api;
pub mod config;
pub mod host;
pub mod i18n;
pub mod operator;
pub mod service;
pub mod storage;
pub mod telemetry;
pub mod types;

/// Shared HTTP / WebSocket `User-Agent` derived at compile time from root `nsh.json`'s `version`.
pub const USER_AGENT: &str = concat!("Dingo/", env!("DINGO_APP_VERSION"));

use std::path::PathBuf;
use std::sync::OnceLock;

use nsh_core::prelude::*;

use crate::operator::{OperatorManager, attach_server_meta};
use crate::types::Snapshot;

static MANAGER: OnceLock<OperatorManager> = OnceLock::new();

/// Initialize or retrieve the global `OperatorManager` on a background worker thread.
///
/// Must NOT be called on the UI/engine thread because initialization performs disk I/O and
/// macOS Keychain lookups. The engine-thread `nsh_core::data_dir()` value is captured cheaply
/// on the engine thread first and passed in here.
fn global_manager_on_worker(nsh_data_dir: Option<PathBuf>) -> &'static OperatorManager {
    MANAGER.get_or_init(|| OperatorManager::new_default(nsh_data_dir))
}

/// Register the `dingo-native` module exports for TSX (`import { Dingo } from "dingo-native"`).
#[native_module("dingo-native")]
fn native(registry: &mut Registry) {
    registry.module::<Dingo>();
}

/// Native Dingo control plane and macOS tunnel bridge.
#[module]
pub struct Dingo;

#[module]
impl Dingo {
    /// Execute a JSON request (`{"action": ...}`) and resolve with a JSON `Snapshot`.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and macOS NetworkExtension
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords,
    /// raw YAML configurations, or raw diagnostic connection records to JavaScript.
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
