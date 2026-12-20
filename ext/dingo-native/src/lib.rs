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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};

use crate::i18n::Locale;
use crate::operator::{OperatorManager, OperatorRequest, OperatorResponse, RequestContext};
use crate::storage::PinSource;
use crate::types::{ClientRequest, ControlErrorKind, FlowRow, Hour, Snapshot, TunnelState};

static MANAGER: OnceLock<OperatorManager> = OnceLock::new();
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Wire names match the shared control contract, including multiword error kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NativeControlErrorKind {
    InvalidRequest,
    Unconfigured,
    Unauthorized,
    Revoked,
    Expired,
    StaleSession,
    Cancelled,
    Network,
    Server,
    Engine,
    Internal,
}

impl From<ControlErrorKind> for NativeControlErrorKind {
    fn from(kind: ControlErrorKind) -> Self {
        match kind {
            ControlErrorKind::InvalidRequest => Self::InvalidRequest,
            ControlErrorKind::Unconfigured => Self::Unconfigured,
            ControlErrorKind::Unauthorized => Self::Unauthorized,
            ControlErrorKind::Revoked => Self::Revoked,
            ControlErrorKind::Expired => Self::Expired,
            ControlErrorKind::StaleSession => Self::StaleSession,
            ControlErrorKind::Cancelled => Self::Cancelled,
            ControlErrorKind::Network => Self::Network,
            ControlErrorKind::Server => Self::Server,
            ControlErrorKind::Engine => Self::Engine,
            ControlErrorKind::Internal => Self::Internal,
        }
    }
}

fn next_request_id() -> u64 {
    loop {
        let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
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
    error_kind: Option<NativeControlErrorKind>,
    active_tcp: u64,
    hours: Vec<NativeHour>,
    flows: Vec<NativeFlowRow>,
    partial: bool,
    server_url: String,
    server_key: String,
    has_default_server: bool,
    is_custom_server: bool,
}

/// Action accepted by `Dingo.windowsUpdate(action)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowsUpdateAction {
    Download,
    Install,
    Cleanup,
}

impl From<WindowsUpdateAction> for windows_update::UpdateAction {
    fn from(action: WindowsUpdateAction) -> Self {
        match action {
            WindowsUpdateAction::Download => Self::Download,
            WindowsUpdateAction::Install => Self::Install,
            WindowsUpdateAction::Cleanup => Self::Cleanup,
        }
    }
}

/// Typed result returned by `Dingo.windowsUpdate(action)`.
#[derive(Debug, Clone, PartialEq, Eq, JsObject, Serialize, Deserialize)]
#[prop(exact)]
pub struct WindowsUpdateResponse {
    /// Whether the Windows update step succeeded.
    pub ok: bool,
    /// Native error detail when `ok` is `false`.
    #[prop(skip_none)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl From<windows_update::UpdateResponse> for WindowsUpdateResponse {
    fn from(response: windows_update::UpdateResponse) -> Self {
        Self {
            ok: response.ok,
            error: response.error,
        }
    }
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
        error_kind: Option<NativeControlErrorKind>,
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
            error_kind: snapshot.error_kind.map(Into::into),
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

impl Request {
    fn into_operator(self) -> (OperatorRequest, RequestContext) {
        use OperatorRequest::Service;
        let (action, locale) = match self {
            Self::Status { locale } => (Service(ClientRequest::Status), locale),
            Self::Login {
                email,
                password,
                locale,
            } => (Service(ClientRequest::Login { email, password }), locale),
            Self::Connect { locale } => (Service(ClientRequest::Connect), locale),
            Self::Disconnect { locale } => (Service(ClientRequest::Disconnect), locale),
            Self::Sync { locale } => (Service(ClientRequest::Sync), locale),
            Self::Logout { locale } => (Service(ClientRequest::Logout), locale),
            Self::Reporting { enabled, locale } => {
                (Service(ClientRequest::Reporting { enabled }), locale)
            }
            Self::Diagnostics { enabled, locale } => {
                (Service(ClientRequest::Diagnostics { enabled }), locale)
            }
            Self::SetServer {
                url,
                public_key,
                source,
                locale,
            } => (
                OperatorRequest::SetServer {
                    url,
                    public_key,
                    source: PinSource::parse_optional(source.as_deref()),
                },
                locale,
            ),
            Self::ResetServer { locale } => (OperatorRequest::ResetServer, locale),
            Self::DiscoverServer { url, locale } => {
                (OperatorRequest::DiscoverServer { url }, locale)
            }
            Self::ProductInfo { locale } => (OperatorRequest::ProductInfo, locale),
            Self::ScanSetupLink { locale } => (OperatorRequest::ScanSetupLink, locale),
        };
        let context = RequestContext {
            request_id: next_request_id(),
            locale: locale.as_deref().map(Locale::parse).unwrap_or_default(),
        };
        (action, context)
    }
}

impl From<OperatorResponse> for Response {
    fn from(response: OperatorResponse) -> Self {
        match response {
            OperatorResponse::Snapshot { snapshot, server } => Self::Snapshot {
                snapshot: NativeSnapshot {
                    server_url: server.server_url,
                    server_key: server.server_key,
                    has_default_server: server.has_default_server,
                    is_custom_server: server.is_custom_server,
                    ..Arc::unwrap_or_clone(snapshot).into()
                },
            },
            OperatorResponse::Discovery(found) => Self::Discovery {
                url: found.url,
                key: found.key,
            },
            OperatorResponse::ProductInfo(info) => Self::ProductInfo {
                version: info.version,
                build: info.build,
            },
            OperatorResponse::Error {
                error,
                request_id,
                error_kind,
            } => Self::Error {
                error,
                request_id,
                error_kind: Some(error_kind.into()),
            },
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn worker_failure(ctx: RequestContext, utility: bool) -> Response {
    let message = "Dingo background worker task terminated unexpectedly.";
    let error = operator::localize_error(message, ctx.locale);
    if utility {
        return Response::Error {
            error,
            request_id: ctx.request_id,
            error_kind: Some(NativeControlErrorKind::Internal),
        };
    }
    let server = MANAGER
        .get()
        .map(OperatorManager::cached_server_meta)
        .unwrap_or_default();
    let mut snapshot = Snapshot::error_snapshot(!server.server_url.is_empty(), message);
    snapshot.request_id = ctx.request_id;
    snapshot.error = Some(error);
    OperatorResponse::Snapshot {
        snapshot: Arc::new(snapshot),
        server,
    }
    .into()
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
    fn native_requests_get_distinct_ids_and_forward_the_typed_fields() {
        let (action, ctx) = Request::Login {
            email: "alice@example.test".into(),
            password: "test".into(),
            locale: Some("zh-Hans".into()),
        }
        .into_operator();
        assert!(
            matches!(action, OperatorRequest::Service(ClientRequest::Login { email, password })
            if email == "alice@example.test" && password == "test")
        );
        assert_eq!(ctx.locale, Locale::Zh);
        assert_ne!(ctx.request_id, 0);
        let (action, next) = Request::SetServer {
            url: "https://example.test".into(),
            public_key: "key".into(),
            source: Some("discovered".into()),
            locale: None,
        }
        .into_operator();
        assert!(
            matches!(action, OperatorRequest::SetServer { url, public_key, source: PinSource::Discovered }
            if url == "https://example.test" && public_key == "key")
        );
        assert_eq!(next.locale, Locale::En);
        assert!(next.request_id > ctx.request_id);
    }

    #[test]
    fn typed_response_converts_utility_and_snapshot_replies() {
        let discovery = OperatorResponse::Discovery(types::DiscoveredService {
            url: "https://dingo.example.com".into(),
            key: "key".into(),
        });
        assert!(matches!(
            Response::from(discovery),
            Response::Discovery { url, key } if url == "https://dingo.example.com" && key == "key"
        ));
        let mut snapshot = Snapshot::error_snapshot(true, "Session changed.");
        snapshot.request_id = 7;
        snapshot.session_epoch = 9;
        snapshot.state = TunnelState::Connected;
        snapshot.hours.push(Hour {
            at: 1,
            uploaded: 2,
            downloaded: 3,
        });
        snapshot.flows.push(FlowRow {
            domain: "example.test".into(),
            ..FlowRow::default()
        });
        let response = OperatorResponse::Snapshot {
            snapshot: Arc::new(snapshot),
            server: operator::ServerMeta {
                server_url: "https://dingo.example.com".into(),
                server_key: "key".into(),
                has_default_server: true,
                is_custom_server: false,
            },
        };
        let Response::Snapshot { snapshot } = response.into() else {
            panic!("expected snapshot")
        };
        assert_eq!(snapshot.state, NativeTunnelState::Connected);
        assert_eq!(snapshot.server_url, "https://dingo.example.com");
        assert_eq!(snapshot.server_key, "key");
        assert!(snapshot.has_default_server);
        assert!(!snapshot.is_custom_server);
        assert_eq!(snapshot.request_id, 7);
        assert_eq!(snapshot.session_epoch, 9);
        assert_eq!(snapshot.error_kind, Some(NativeControlErrorKind::StaleSession));
        assert_eq!(snapshot.hours[0].downloaded, 3);
        assert_eq!(snapshot.flows[0].domain, "example.test");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn worker_failures_keep_response_shape_locale_and_id() {
        let ctx = RequestContext {
            request_id: 37,
            locale: Locale::Zh,
        };
        let Response::Snapshot { snapshot } = worker_failure(ctx, false) else {
            panic!("expected snapshot")
        };
        assert_eq!(snapshot.request_id, 37);
        assert_eq!(snapshot.error_kind, Some(NativeControlErrorKind::Internal));
        assert_eq!(
            snapshot.error.as_deref(),
            Some("Dingo 后台工作任务意外终止。")
        );
        assert!(
            matches!(worker_failure(ctx, true), Response::Error { request_id: 37, error, error_kind }
            if Some(&error) == snapshot.error.as_ref() && error_kind == snapshot.error_kind)
        );
    }

    #[test]
    fn typed_windows_update_contract_matches_wire_shape() {
        assert_eq!(
            serde_json::to_value(WindowsUpdateAction::Download).unwrap(),
            serde_json::json!("download")
        );
        assert_eq!(
            serde_json::to_value(WindowsUpdateAction::Install).unwrap(),
            serde_json::json!("install")
        );
        assert_eq!(
            serde_json::to_value(WindowsUpdateAction::Cleanup).unwrap(),
            serde_json::json!("cleanup")
        );
        assert_eq!(
            windows_update::UpdateAction::from(WindowsUpdateAction::Download),
            windows_update::UpdateAction::Download
        );
        assert_eq!(
            windows_update::UpdateAction::from(WindowsUpdateAction::Install),
            windows_update::UpdateAction::Install
        );
        assert_eq!(
            windows_update::UpdateAction::from(WindowsUpdateAction::Cleanup),
            windows_update::UpdateAction::Cleanup
        );

        let ok: WindowsUpdateResponse = windows_update::UpdateResponse::ok().into();
        assert_eq!(
            serde_json::to_value(&ok).unwrap(),
            serde_json::json!({ "ok": true })
        );

        let err: WindowsUpdateResponse =
            windows_update::UpdateResponse::err("Update worker stopped.").into();
        assert_eq!(
            serde_json::to_value(&err).unwrap(),
            serde_json::json!({ "ok": false, "error": "Update worker stopped." })
        );
    }
}

#[module]
impl Dingo {
    /// Download a verified update, request its installation after confirmation, or clean up what
    /// was staged (Windows desktop only). Everything is fetched through the configured Dingo
    /// server, or the official release when none is configured, never both
    /// (`dingo_core::update_proxy`); installing fetches nothing.
    pub async fn windows_update(action: WindowsUpdateAction) -> WindowsUpdateResponse {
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
                crate::windows_update::handle(action.into(), &source).into()
            })
            .await
            .unwrap_or_else(|_| {
                windows_update::UpdateResponse::err("Update worker stopped.").into()
            })
        }
        #[cfg(any(target_arch = "wasm32", target_os = "ios", target_os = "android"))]
        {
            let _ = action;
            windows_update::UpdateResponse::err(
                "Desktop updates are not supported on this platform.",
            )
            .into()
        }
    }

    /// Execute a typed request and convert the core response on the worker.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and platform NetworkExtension/service
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords, raw YAML
    /// configurations, or raw diagnostic connection records to JavaScript.
    pub async fn request(payload: Request) -> Response {
        let (request, ctx) = payload.into_operator();
        // Only resolve NSH's data_dir handle on the engine thread (no disk or Keychain I/O here).
        let nsh_data_dir = nsh_core::data_dir();

        #[cfg(not(target_arch = "wasm32"))]
        {
            let utility = matches!(
                request,
                OperatorRequest::DiscoverServer { .. }
                    | OperatorRequest::ProductInfo
                    | OperatorRequest::ScanSetupLink
            );
            blocking(move || {
                global_manager_on_worker(nsh_data_dir)
                    .handle_request(request, ctx)
                    .into()
            })
            .await
            .unwrap_or_else(|_| worker_failure(ctx, utility))
        }

        #[cfg(target_arch = "wasm32")]
        {
            global_manager_on_worker(nsh_data_dir)
                .handle_request(request, ctx)
                .into()
        }
    }
}
