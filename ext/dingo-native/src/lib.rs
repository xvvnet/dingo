//! Dingo NSH native module (`dingo-native`).
//!
//! Thin NSH wrapper over the NSH-free `dingo-core` crate, exporting typed Dingo request/response
//! props and `Dingo.windows_update(action)` to TSX while re-exporting all core modules for desktop and
//! integration test backwards compatibility.

pub mod android_ipc;
pub mod windows_update;

mod baseline;

pub use dingo_core::{
    ProductInfo, api, config, coordination, device_info, host, i18n, operator, product_info,
    service, storage, telemetry, types, user_agent,
};

#[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
pub use dingo_core::update_proxy;

#[cfg(not(target_os = "android"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nsh_core::prelude::*;
use serde::{Deserialize, Serialize};

use crate::baseline::{Baselines, Plan};
use crate::i18n::Locale;
use crate::operator::{OperatorManager, OperatorRequest, OperatorResponse, RequestContext};
use crate::storage::PinSource;
use crate::types::{
    ClientRequest, ControlErrorKind, EngineResourceSource, FlowRow, Hour, Snapshot, TunnelState,
};

static MANAGER: OnceLock<OperatorManager> = OnceLock::new();
/// The one list state a status reply may be measured against (see `baseline.rs`).
static BASELINES: Baselines = Baselines::new();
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
#[cfg(not(target_os = "android"))]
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

/// Seed the `:vpn`-process baseline namespace once during Android `:vpn` initialization so
/// baseline ids can never collide across `:vpn` process restarts.
pub fn seed_android_baselines(seed: u64) {
    BASELINES.seed_process_namespace(seed);
}

/// Dispatch one raw UTF-8 JSON IPC request in the Android `:vpn` process against its single
/// process-global `OperatorManager`.
pub fn handle_android_vpn_request(manager: &OperatorManager, raw_payload: &[u8]) -> Vec<u8> {
    android_ipc::handle_vpn_ipc_request(manager, &BASELINES, raw_payload)
}

/// Typed request props exposed to TSX. The serde representation stays compatible with the
/// existing `dingo-core` JSON adapter so older internal callers can continue to share it.
#[derive(Debug, Clone, JsObject, Serialize, Deserialize)]
#[prop(tag = "action", exact)]
#[serde(tag = "action")]
pub enum Request {
    #[prop(rename = "status")]
    #[serde(rename = "status")]
    Status {
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
        /// The `baseline` of the reply whose hours and flows the caller holds. Left out: it holds none, and
        /// both lists come in full. Only a status request may name one.
        #[prop(skip_none)]
        #[serde(skip_serializing_if = "Option::is_none")]
        baseline: Option<u64>,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeTunnelState {
    #[default]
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
pub struct NativeTraffic {
    session_epoch: u64,
    connected_at: u64,
    sampled_at: u64,
    uploaded: u64,
    downloaded: u64,
}

impl NativeTraffic {
    fn read(manager: &OperatorManager, request_id: u64) -> Option<Self> {
        let sample = manager.traffic(request_id)?;
        Some(Self {
            session_epoch: sample.session_epoch,
            connected_at: sample.connected_at?,
            sampled_at: sample.sampled_at?,
            uploaded: sample.uploaded,
            downloaded: sample.downloaded,
        })
    }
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
    /// The hours, oldest first. Absent (not empty): equal to those of the baseline `reuse` names. An empty
    /// list is a real one.
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hours: Option<Vec<NativeHour>>,
    /// The connections, newest first; absent like `hours`.
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flows: Option<Vec<NativeFlowRow>>,
    /// Names the lists of this reply (those sent here, and those left out as equal to `reuse`'s): what a
    /// caller that adopted them sends as `baseline` next. Absent: nothing to name.
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline: Option<u64>,
    /// The `baseline` the absent lists are equal to. Present exactly when `hours` or `flows` is absent.
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reuse: Option<u64>,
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

/// Action accepted by `Dingo.androidUpdate(action)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AndroidUpdateAction {
    Check,
    Download,
    Install,
    Cancel,
    Status,
}

impl AndroidUpdateAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Download => "download",
            Self::Install => "install",
            Self::Cancel => "cancel",
            Self::Status => "status",
        }
    }
}

/// Typed result returned by `Dingo.androidUpdate(action)`.
#[derive(Debug, Clone, PartialEq, Eq, JsObject, Serialize, Deserialize)]
#[prop(exact)]
#[serde(rename_all = "camelCase")]
pub struct AndroidUpdateResponse {
    /// Update state: `idle`, `checking`, `current`, `available`, `downloading`, `ready`,
    /// `installing`, or `error`.
    pub state: String,
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<u64>,
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Stable, language-neutral reason for `error` (or for a cancelled install, which leaves `state`
    /// `ready`); the page words it in the user's language. Absent for failures with no stable reason.
    #[prop(skip_none)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl AndroidUpdateResponse {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            state: "error".to_owned(),
            version: None,
            received: None,
            total: None,
            error: Some(message.into()),
            notes: None,
            code: None,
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

impl NativeSnapshot {
    /// Reads the core's snapshot (shared with its cache, so never moved out of) and sends the lists `plan` says.
    fn build(snapshot: &Snapshot, server: operator::ServerMeta, plan: Plan) -> Self {
        Self {
            request_id: snapshot.request_id,
            session_epoch: snapshot.session_epoch,
            configured: snapshot.configured,
            account: snapshot.account.clone(),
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
            error: snapshot.error.clone(),
            error_kind: snapshot.error_kind.map(Into::into),
            active_tcp: snapshot.active_tcp,
            hours: plan
                .hours
                .then(|| snapshot.hours.iter().map(Into::into).collect()),
            flows: plan
                .flows
                .then(|| snapshot.flows.iter().map(Into::into).collect()),
            baseline: plan.baseline,
            reuse: plan.reuse,
            partial: snapshot.partial,
            server_url: server.server_url,
            server_key: server.server_key,
            has_default_server: server.has_default_server,
            is_custom_server: server.is_custom_server,
        }
    }
}

impl From<&Hour> for NativeHour {
    fn from(hour: &Hour) -> Self {
        Self {
            at: hour.at,
            uploaded: hour.uploaded,
            downloaded: hour.downloaded,
        }
    }
}

impl From<&FlowRow> for NativeFlowRow {
    fn from(flow: &FlowRow) -> Self {
        #[cfg(test)]
        BUILT_FLOWS.with(|n| n.set(n.get() + 1));
        Self {
            id: flow.id.clone(),
            started_at: flow.started_at,
            ended_at: flow.ended_at,
            domain: flow.domain.clone(),
            rule: flow.rule.clone(),
            policy: flow.policy.clone(),
            outbound: flow.outbound.clone(),
            uploaded: flow.uploaded,
            downloaded: flow.downloaded,
            count: flow.count,
            network: flow.network.clone(),
            status: flow.status.clone(),
            latency_ms: flow.latency_ms,
        }
    }
}

// How many rows were built for JS in this test thread: what the incremental replies exist to keep down.
#[cfg(test)]
thread_local! {
    static BUILT_FLOWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a request's reply may leave out the lists its caller already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lists {
    /// Every list in full, nothing named: every request but a status poll.
    Full,
    /// A status poll, and the baseline its caller named (none: it holds no lists).
    Status { baseline: Option<u64> },
}

impl Request {
    pub(crate) fn lists(&self) -> Lists {
        match self {
            Self::Status { baseline, .. } => Lists::Status {
                baseline: *baseline,
            },
            _ => Lists::Full,
        }
    }

    pub(crate) fn into_operator(self) -> (OperatorRequest, RequestContext) {
        use OperatorRequest::Service;
        let (action, locale) = match self {
            Self::Status { locale, .. } => (Service(ClientRequest::Status), locale),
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
        Self::from_operator(response, Lists::Full, &BASELINES)
    }
}

impl Response {
    pub(crate) fn from_operator(
        response: OperatorResponse,
        lists: Lists,
        baselines: &Baselines,
    ) -> Self {
        match response {
            OperatorResponse::Snapshot { snapshot, server } => {
                let plan = match lists {
                    Lists::Full => Plan::FULL,
                    Lists::Status { baseline } => baselines.plan(baseline, &snapshot, &server),
                };
                Self::Snapshot {
                    snapshot: NativeSnapshot::build(&snapshot, server, plan),
                }
            }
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
        assert_eq!(snapshot.hours.as_ref().unwrap()[0].downloaded, 3);
        assert_eq!(snapshot.flows.as_ref().unwrap()[0].domain, "example.test");
        // Only a status poll that names a baseline takes part: everything else is full and names nothing.
        assert_eq!((snapshot.baseline, snapshot.reuse), (None, None));
    }

    fn status_reply(snapshot: &Arc<Snapshot>, meta: &operator::ServerMeta) -> OperatorResponse {
        OperatorResponse::Snapshot {
            snapshot: Arc::clone(snapshot),
            server: meta.clone(),
        }
    }

    fn live_snapshot(flows: usize) -> Arc<Snapshot> {
        let mut snapshot = Snapshot::disconnected(true);
        snapshot.session_epoch = 4;
        snapshot.account = Some("me@example.test".into());
        snapshot.hours = vec![Hour {
            at: 3_600_000,
            uploaded: 1,
            downloaded: 2,
        }];
        snapshot.flows = (0..flows)
            .map(|i| FlowRow {
                id: format!("flow-{i}"),
                domain: format!("d{i}.example.test"),
                ..FlowRow::default()
            })
            .collect();
        Arc::new(snapshot)
    }

    fn built() -> usize {
        BUILT_FLOWS.with(|n| n.replace(0))
    }

    #[test]
    fn a_poll_with_nothing_new_builds_no_rows_and_a_changed_list_alone_is() {
        let baselines = Baselines::new();
        let meta = operator::ServerMeta::default();
        let lists = |baseline| Lists::Status { baseline };
        let snapshot_of = |response: Response| match response {
            Response::Snapshot { snapshot } => snapshot,
            _ => panic!("expected snapshot"),
        };
        built();

        let first = live_snapshot(2000);
        let full = snapshot_of(Response::from_operator(
            status_reply(&first, &meta),
            lists(None),
            &baselines,
        ));
        assert_eq!(built(), 2000);
        assert_eq!(full.flows.as_ref().map(Vec::len), Some(2000));
        assert_eq!(full.hours.as_ref().map(Vec::len), Some(1));
        let id = full.baseline.expect("first reply names a baseline");
        assert_eq!(full.reuse, None);

        // The core builds a new snapshot each poll: equal lists, another allocation.
        let same = Arc::new((*first).clone());
        let quiet = snapshot_of(Response::from_operator(
            status_reply(&same, &meta),
            lists(Some(id)),
            &baselines,
        ));
        assert_eq!(built(), 0, "no row is built for lists that did not change");
        assert!(quiet.hours.is_none() && quiet.flows.is_none());
        assert_eq!((quiet.baseline, quiet.reuse), (Some(id), Some(id)));
        // The scalars still travel: counters, state and ids are never left out.
        assert_eq!(quiet.session_epoch, 4);
        assert_eq!(quiet.account.as_deref(), Some("me@example.test"));

        let mut moved = (*first).clone();
        moved.flows[0].downloaded += 10;
        let changed = snapshot_of(Response::from_operator(
            status_reply(&Arc::new(moved), &meta),
            lists(Some(id)),
            &baselines,
        ));
        assert_eq!(built(), 2000);
        assert!(changed.hours.is_none());
        assert_eq!(changed.flows.as_ref().map(Vec::len), Some(2000));
        assert_eq!(changed.reuse, Some(id));
        assert_ne!(changed.baseline, Some(id));
    }

    #[test]
    fn requests_that_are_not_status_polls_never_use_a_baseline() {
        let baselines = Baselines::new();
        let meta = operator::ServerMeta::default();
        let first = live_snapshot(3);
        let Response::Snapshot { snapshot } = Response::from_operator(
            status_reply(&first, &meta),
            Lists::Status { baseline: None },
            &baselines,
        ) else {
            panic!("expected snapshot")
        };
        let id = snapshot.baseline;
        assert!(id.is_some());
        assert_eq!(Request::Connect { locale: None }.lists(), Lists::Full);
        let Response::Snapshot { snapshot } =
            Response::from_operator(status_reply(&first, &meta), Lists::Full, &baselines)
        else {
            panic!("expected snapshot")
        };
        assert_eq!(snapshot.flows.as_ref().map(Vec::len), Some(3));
        assert_eq!((snapshot.baseline, snapshot.reuse), (None, None));
    }

    #[test]
    fn the_baseline_travels_in_a_status_request_and_is_left_out_when_not_held() {
        let with = Request::Status {
            locale: Some("zh".to_owned()),
            baseline: Some(12),
        };
        assert_eq!(with.lists(), Lists::Status { baseline: Some(12) });
        assert_eq!(
            serde_json::to_value(with).unwrap(),
            serde_json::json!({ "action": "status", "locale": "zh", "baseline": 12 })
        );
        let without = Request::Status {
            locale: None,
            baseline: None,
        };
        assert_eq!(
            serde_json::to_value(without).unwrap(),
            serde_json::json!({ "action": "status" })
        );
    }

    #[test]
    fn left_out_lists_are_absent_in_json_and_empty_lists_are_not() {
        let baselines = Baselines::new();
        let meta = operator::ServerMeta::default();
        let first = live_snapshot(1);
        let id = baselines.plan(None, &first, &meta).baseline;
        let Response::Snapshot { snapshot: quiet } = Response::from_operator(
            status_reply(&Arc::new((*first).clone()), &meta),
            Lists::Status { baseline: id },
            &baselines,
        ) else {
            panic!("expected snapshot")
        };
        let value = serde_json::to_value(&quiet).unwrap();
        assert!(value.get("hours").is_none() && value.get("flows").is_none());
        assert_eq!(value["reuse"], serde_json::json!(id));
        let mut empty = (*first).clone();
        empty.flows.clear();
        let Response::Snapshot { snapshot: emptied } = Response::from_operator(
            status_reply(&Arc::new(empty), &meta),
            Lists::Status { baseline: id },
            &baselines,
        ) else {
            panic!("expected snapshot")
        };
        let value = serde_json::to_value(&emptied).unwrap();
        assert_eq!(value["flows"], serde_json::json!([]));
        assert!(value.get("hours").is_none());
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

#[cfg(not(target_arch = "wasm32"))]
async fn resource_source_worker<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, JsError> {
    blocking(work)
        .await
        .unwrap_or_else(|_| Err("Engine resource settings worker stopped.".to_owned()))
        .map_err(JsError::Error)
}

#[module]
impl Dingo {
    /// A missed sample is silent. Only full status replies can change the connection state.
    pub async fn traffic() -> Option<NativeTraffic> {
        #[cfg(target_arch = "wasm32")]
        return None;

        #[cfg(not(target_arch = "wasm32"))]
        blocking(|| {
            #[cfg(target_os = "android")]
            return android_ipc::read_traffic(android_ipc::android_ui_bridge()?.as_ref());

            #[cfg(not(target_os = "android"))]
            NativeTraffic::read(MANAGER.get()?, next_request_id())
        })
        .await
        .ok()
        .flatten()
    }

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

    /// Check for, download, install, cancel, or inspect Android APK updates via
    /// `net.xvv.dingo.update.ApkUpdates`. Supplies `serverUrl` from the authoritative `:vpn`
    /// `OperatorManager` and never trusts JavaScript for update URLs.
    pub async fn android_update(action: AndroidUpdateAction) -> AndroidUpdateResponse {
        #[cfg(target_os = "android")]
        {
            blocking(move || match android_ipc::android_ui_bridge() {
                Some(bridge) => android_ipc::dispatch_android_update(bridge.as_ref(), action),
                None => AndroidUpdateResponse::error(
                    "Android runtime UI bridge is not initialized.",
                ),
            })
            .await
            .unwrap_or_else(|_| AndroidUpdateResponse::error("Update worker stopped."))
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = action;
            AndroidUpdateResponse::error("Android updates are not supported on this platform.")
        }
    }

    /// Where the engine downloads rule sets and geodata from on this device: `dingo` or `direct`.
    pub async fn get_engine_resource_source() -> Result<String, JsError> {
        #[cfg(target_arch = "wasm32")]
        return Ok("dingo".to_owned());

        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(not(target_os = "android"))]
            let nsh_data_dir = nsh_core::data_dir();
            resource_source_worker(move || {
                #[cfg(target_os = "android")]
                return android_ipc::engine_resource_source(None);

                #[cfg(not(target_os = "android"))]
                global_manager_on_worker(nsh_data_dir)
                    .engine_resource_source()
                    .map(|source| source.as_str().to_owned())
            })
            .await
        }
    }

    /// Save `dingo` or `direct` for this device. The next download uses it, also in a running
    /// engine. Rejects any other value, and when saving fails.
    pub async fn set_engine_resource_source(source: String) -> Result<(), JsError> {
        #[cfg(target_arch = "wasm32")]
        return EngineResourceSource::parse(&source)
            .map(|_| ())
            .map_err(JsError::Error);

        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(not(target_os = "android"))]
            let nsh_data_dir = nsh_core::data_dir();
            resource_source_worker(move || {
                let source = EngineResourceSource::parse(&source)?;
                #[cfg(target_os = "android")]
                return android_ipc::engine_resource_source(Some(source)).map(|_| ());

                #[cfg(not(target_os = "android"))]
                global_manager_on_worker(nsh_data_dir).set_engine_resource_source(source)
            })
            .await
        }
    }

    /// Execute a typed request and convert the core response on the worker.
    ///
    /// Captures `nsh_core::data_dir()` cheaply on the engine thread and defers service
    /// construction (Keychain + disk I/O), network requests, and platform NetworkExtension/service
    /// bridge calls onto a blocking worker thread. Never exposes tokens, passwords, raw YAML
    /// configurations, or raw diagnostic connection records to JavaScript.
    pub async fn request(payload: Request) -> Response {
        #[cfg(target_os = "android")]
        {
            let ctx = RequestContext {
                request_id: next_request_id(),
                locale: Locale::En,
            };
            let utility = matches!(
                payload,
                Request::DiscoverServer { .. }
                    | Request::ProductInfo { .. }
                    | Request::ScanSetupLink { .. }
            );
            blocking(move || match android_ipc::android_ui_bridge() {
                Some(bridge) => android_ipc::dispatch_ui_request(bridge.as_ref(), payload),
                None => worker_failure(ctx, utility),
            })
            .await
            .unwrap_or_else(|_| worker_failure(ctx, utility))
        }

        #[cfg(all(not(target_arch = "wasm32"), not(target_os = "android")))]
        {
            let lists = payload.lists();
            let (request, ctx) = payload.into_operator();
            // Only resolve NSH's data_dir handle on the engine thread (no disk or Keychain I/O here).
            let nsh_data_dir = nsh_core::data_dir();
            let utility = matches!(
                request,
                OperatorRequest::DiscoverServer { .. }
                    | OperatorRequest::ProductInfo
                    | OperatorRequest::ScanSetupLink
            );
            blocking(move || {
                let response = global_manager_on_worker(nsh_data_dir).handle_request(request, ctx);
                Response::from_operator(response, lists, &BASELINES)
            })
            .await
            .unwrap_or_else(|_| worker_failure(ctx, utility))
        }

        #[cfg(target_arch = "wasm32")]
        {
            let lists = payload.lists();
            let (request, ctx) = payload.into_operator();
            let nsh_data_dir = nsh_core::data_dir();
            let response = global_manager_on_worker(nsh_data_dir).handle_request(request, ctx);
            Response::from_operator(response, lists, &BASELINES)
        }
    }
}
