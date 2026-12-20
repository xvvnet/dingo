//! Dingo NSH native module (`dingo-native`).
//!
//! Thin NSH wrapper over the NSH-free `dingo-core` crate, exporting typed Dingo request/response
//! props and `Dingo.windows_update(action)` to TSX while re-exporting all core modules for desktop and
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
use std::sync::atomic::{AtomicU64, Ordering};

use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};

use crate::operator::{OperatorManager, attach_server_meta};
use crate::types::{ControlErrorKind, FlowRow, Hour, Snapshot, TunnelState};

static MANAGER: OnceLock<OperatorManager> = OnceLock::new();
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn control_error_kind_name(kind: ControlErrorKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "internal".to_owned())
}

fn attach_request_id(raw: &str, request_id: u64) -> String {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return raw.to_owned();
    };
    if let Some(object) = value.as_object_mut() {
        object
            .entry("requestId".to_owned())
            .or_insert_with(|| serde_json::json!(request_id));
        return value.to_string();
    }
    raw.to_owned()
}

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

/// Typed request props exposed to TSX. The serde representation stays compatible with the
/// existing `dingo-core` JSON adapter so older internal callers can continue to share it.
#[derive(Debug, Clone, JsObject, Serialize)]
#[prop(tag = "action", exact)]
#[serde(tag = "action")]
pub enum Request {
    #[prop(rename = "status")]
    #[serde(rename = "status")]
    Status {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "login")]
    #[serde(rename = "login")]
    Login {
        email: String,
        password: String,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "connect")]
    #[serde(rename = "connect")]
    Connect {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "disconnect")]
    #[serde(rename = "disconnect")]
    Disconnect {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "sync")]
    #[serde(rename = "sync")]
    Sync {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "logout")]
    #[serde(rename = "logout")]
    Logout {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "reporting")]
    #[serde(rename = "reporting")]
    Reporting {
        enabled: bool,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "diagnostics")]
    #[serde(rename = "diagnostics")]
    Diagnostics {
        enabled: bool,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "setServer")]
    #[serde(rename = "setServer")]
    SetServer {
        url: String,
        #[prop(rename = "publicKey")]
        #[serde(rename = "publicKey")]
        public_key: String,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "resetServer")]
    #[serde(rename = "resetServer")]
    ResetServer {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "discoverServer")]
    #[serde(rename = "discoverServer")]
    DiscoverServer {
        url: String,
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "productInfo")]
    #[serde(rename = "productInfo")]
    ProductInfo {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    #[prop(rename = "scanSetupLink")]
    #[serde(rename = "scanSetupLink")]
    ScanSetupLink {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeTunnelState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, JsObject, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeHour {
    at: u64,
    uploaded: u64,
    downloaded: u64,
}

#[derive(Debug, Clone, JsObject, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeFlowRow {
    id: String,
    started_at: u64,
    ended_at: u64,
    domain: String,
    rule: String,
    policy: String,
    outbound: String,
    uploaded: u64,
    downloaded: u64,
    count: u64,
    network: Option<String>,
    status: Option<String>,
    latency_ms: Option<u64>,
}

#[derive(Debug, Clone, JsObject, Serialize, Deserialize)]
#[prop(exact)]
#[serde(rename_all = "camelCase")]
pub struct NativeSnapshot {
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    session_epoch: u64,
    configured: bool,
    account: Option<String>,
    state: NativeTunnelState,
    uploaded: u64,
    downloaded: u64,
    connected_at: Option<u64>,
    revision: u64,
    reporting: bool,
    diagnostics: bool,
    error: Option<String>,
    #[serde(default)]
    error_kind: Option<String>,
    active_tcp: u64,
    hours: Vec<NativeHour>,
    flows: Vec<NativeFlowRow>,
    partial: bool,
    server_url: String,
    server_key: String,
    has_default_server: bool,
    is_custom_server: bool,
}

/// Typed response props exposed to TSX. The `kind` tag makes utility responses and control-plane
/// snapshots safely distinguishable without asking the caller to parse JSON.
#[derive(Debug, Clone, JsObject)]
#[prop(tag = "kind", exact)]
pub enum Response {
    Snapshot { snapshot: NativeSnapshot },
    Discovery { url: String, key: String },
    ProductInfo { version: String, build: String },
    Error {
        error: String,
        request_id: u64,
        error_kind: Option<String>,
    },
}

impl From<Snapshot> for NativeSnapshot {
    fn from(snapshot: Snapshot) -> Self {
        Self {
            request_id: snapshot.request_id,
            session_epoch: snapshot.session_epoch,
            configured: snapshot.configured,
            account: snapshot.account,
            state: match snapshot.state {
                TunnelState::Disconnected => NativeTunnelState::Disconnected,
                TunnelState::Connecting => NativeTunnelState::Connecting,
                TunnelState::Connected => NativeTunnelState::Connected,
                TunnelState::Disconnecting => NativeTunnelState::Disconnecting,
                TunnelState::Error => NativeTunnelState::Error,
            },
            uploaded: snapshot.uploaded,
            downloaded: snapshot.downloaded,
            connected_at: snapshot.connected_at,
            revision: snapshot.revision,
            reporting: snapshot.reporting,
            diagnostics: snapshot.diagnostics,
            error: snapshot.error,
            error_kind: snapshot.error_kind.map(control_error_kind_name),
            active_tcp: snapshot.active_tcp,
            hours: snapshot.hours.into_iter().map(Into::into).collect(),
            flows: snapshot.flows.into_iter().map(Into::into).collect(),
            partial: snapshot.partial,
            server_url: String::new(),
            server_key: String::new(),
            has_default_server: false,
            is_custom_server: false,
        }
    }
}

impl From<Hour> for NativeHour {
    fn from(hour: Hour) -> Self {
        Self {
            at: hour.at,
            uploaded: hour.uploaded,
            downloaded: hour.downloaded,
        }
    }
}

impl From<FlowRow> for NativeFlowRow {
    fn from(flow: FlowRow) -> Self {
        Self {
            id: flow.id,
            started_at: flow.started_at,
            ended_at: flow.ended_at,
            domain: flow.domain,
            rule: flow.rule,
            policy: flow.policy,
            outbound: flow.outbound,
            uploaded: flow.uploaded,
            downloaded: flow.downloaded,
            count: flow.count,
            network: flow.network,
            status: flow.status,
            latency_ms: flow.latency_ms,
        }
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    #[test]
    fn typed_request_keeps_the_core_json_shape() {
        let request = Request::SetServer {
            url: "https://dingo.example.com".to_owned(),
            public_key: "key".to_owned(),
            source: Some("discovered".to_owned()),
            locale: Some("zh".to_owned()),
        };
        let value = serde_json::to_value(request).expect("typed request should serialize");
        assert_eq!(
            value,
            serde_json::json!({
                "action": "setServer",
                "url": "https://dingo.example.com",
                "publicKey": "key",
                "source": "discovered",
                "locale": "zh",
            })
        );
    }

    #[test]
    fn typed_response_converts_utility_and_snapshot_replies() {
        let discovery = response_from_json(
            &Request::DiscoverServer {
                url: "https://dingo.example.com".to_owned(),
                locale: None,
            },
            r#"{"ok":true,"url":"https://dingo.example.com","key":"key"}"#,
        );
        assert!(matches!(
            discovery,
            Response::Discovery { url, key } if url == "https://dingo.example.com" && key == "key"
        ));

        let snapshot = response_from_json(
            &Request::Status { locale: None },
            r#"{
                "configured":true,
                "requestId":7,
                "sessionEpoch":9,
                "account":null,
                "state":"connected",
                "uploaded":1,
                "downloaded":2,
                "connectedAt":3,
                "revision":4,
                "reporting":false,
                "diagnostics":false,
                "error":null,
                "activeTcp":0,
                "hours":[],
                "flows":[],
                "partial":false,
                "serverUrl":"https://dingo.example.com",
                "serverKey":"key",
                "hasDefaultServer":true,
                "isCustomServer":false
            }"#,
        );
        assert!(matches!(
            snapshot,
            Response::Snapshot { snapshot }
                if snapshot.state == NativeTunnelState::Connected
                    && snapshot.server_url == "https://dingo.example.com"
                    && snapshot.request_id == 7
                    && snapshot.session_epoch == 9
        ));
    }
}

fn response_from_json(request: &Request, raw: &str) -> Response {
    match request {
        Request::DiscoverServer { .. } | Request::ScanSetupLink { .. } => {
            #[derive(Deserialize)]
            struct Reply {
                ok: bool,
                url: Option<String>,
                key: Option<String>,
                error: Option<String>,
                #[serde(rename = "requestId")]
                request_id: Option<u64>,
                #[serde(rename = "errorKind")]
                error_kind: Option<String>,
            }
            match serde_json::from_str::<Reply>(raw) {
                Ok(reply) if reply.ok => match (reply.url, reply.key) {
                    (Some(url), Some(key)) => Response::Discovery { url, key },
                    _ => Response::Error {
                        error: String::new(),
                        request_id: reply.request_id.unwrap_or(0),
                        error_kind: reply.error_kind,
                    },
                },
                Ok(reply) => Response::Error {
                    error: reply.error.unwrap_or_default(),
                    request_id: reply.request_id.unwrap_or(0),
                    error_kind: reply.error_kind,
                },
                Err(_) => Response::Error {
                    error: String::new(),
                    request_id: 0,
                    error_kind: None,
                },
            }
        }
        Request::ProductInfo { .. } => {
            #[derive(Deserialize)]
            struct Reply {
                ok: bool,
                version: Option<String>,
                build: Option<String>,
                error: Option<String>,
                #[serde(rename = "requestId")]
                request_id: Option<u64>,
                #[serde(rename = "errorKind")]
                error_kind: Option<String>,
            }
            match serde_json::from_str::<Reply>(raw) {
                Ok(reply) if reply.ok => match (reply.version, reply.build) {
                    (Some(version), Some(build)) => Response::ProductInfo { version, build },
                    _ => Response::Error {
                        error: String::new(),
                        request_id: reply.request_id.unwrap_or(0),
                        error_kind: reply.error_kind,
                    },
                },
                Ok(reply) => Response::Error {
                    error: reply.error.unwrap_or_default(),
                    request_id: reply.request_id.unwrap_or(0),
                    error_kind: reply.error_kind,
                },
                Err(_) => Response::Error {
                    error: String::new(),
                    request_id: 0,
                    error_kind: None,
                },
            }
        }
        _ => match serde_json::from_str::<NativeSnapshot>(raw) {
            Ok(snapshot) => Response::Snapshot { snapshot },
            Err(_) => Response::Error {
                error: String::new(),
                request_id: 0,
                error_kind: None,
            },
        },
    }
}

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
                    Some(server) => {
                        update_proxy::manifest_url(&server)
                            .map(Some)
                            .ok_or_else(|| {
                                "The configured Dingo server cannot serve updates.".to_owned()
                            })
                    }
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
            r#"{"ok":false,"error":"Desktop updates are not supported on this platform."}"#
                .to_owned()
        }
    }

    /// Execute a typed request prop and resolve with a typed response prop. The worker converts the
    /// props at this native boundary to the existing `dingo-core` JSON adapter.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and platform NetworkExtension/service
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords, raw YAML
    /// configurations, or raw diagnostic connection records to JavaScript.
    pub async fn request(payload: Request) -> Response {
        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let payload_json = serde_json::to_value(&payload)
            .ok()
            .and_then(|mut value| {
                let object = value.as_object_mut()?;
                object.insert("requestId".to_owned(), serde_json::json!(request_id));
                Some(value.to_string())
            })
            .unwrap_or_else(|| "{}".to_owned());
        // Only resolve NSH's data_dir handle on the engine thread (no disk or Keychain I/O here).
        let nsh_data_dir = nsh_core::data_dir();

        #[cfg(not(target_arch = "wasm32"))]
        {
            let locale = crate::i18n::Locale::from_request_json(&payload_json);
            match blocking(move || {
                let manager = global_manager_on_worker(nsh_data_dir);
                manager.handle_request_json(&payload_json)
            })
            .await
            {
                Ok(json) => response_from_json(&payload, &attach_request_id(&json, request_id)),
                Err(_) => {
                    let meta = MANAGER
                        .get()
                        .map(OperatorManager::cached_server_meta)
                        .unwrap_or_default();
                    let snap = Snapshot::error_snapshot(
                        !meta.server_url.is_empty(),
                        "Dingo background worker task terminated unexpectedly.",
                    );
                    let mut snap = snap;
                    snap.request_id = request_id;
                    let raw = attach_server_meta(&snap.to_json_string(), &meta, locale);
                    response_from_json(&payload, &attach_request_id(&raw, request_id))
                }
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let manager = global_manager_on_worker(nsh_data_dir);
            response_from_json(
                &payload,
                &attach_request_id(&manager.handle_request_json(&payload_json), request_id),
            )
        }
    }
}
