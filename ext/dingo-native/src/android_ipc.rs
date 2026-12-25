//! Android two-process control-plane IPC between the UI process (`NshView` / `Dingo` module)
//! and the `:vpn` service process (which owns the single process-global `OperatorManager`).
//!
//! Security & reliability invariants:
//! - Payloads are UTF-8 JSON bytes exchanged strictly over Android private Binder IPC
//!   (`net.xvv.dingo.vpn.VpnClient` <-> `ControlService` <-> `Native.request`).
//! - Payloads and credentials are never logged; request buffers containing credentials are
//!   zeroized immediately after IPC dispatch.
//! - Request correlation (`requestId`) is preserved end-to-end across processes.
//! - Baseline ids use a per-process random namespace in `:vpn` so `:vpn` crashes/restarts can
//!   never cause stale list reuse in the surviving UI process.
//! - `Dingo.androidUpdate` always queries authoritative `serverUrl` from `:vpn`'s
//!   `OperatorManager::update_server()` and never trusts JavaScript for update URLs.

use std::sync::{Arc, Mutex, OnceLock};

use dingo_core::i18n::Locale;
use dingo_core::operator::{self, OperatorManager, OperatorRequest, RequestContext, ServerMeta};
use dingo_core::types::{ControlErrorKind, EngineResourceSource, Snapshot};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::baseline::Baselines;
use crate::{
    AndroidUpdateAction, AndroidUpdateResponse, NativeControlErrorKind, NativeSnapshot,
    NativeTraffic, NativeTunnelState, Request, Response, next_request_id,
};

/// Maximum incoming IPC request payload accepted by `:vpn` (matches `VpnLimits.MAX_REQUEST`).
pub const MAX_IPC_REQUEST_BYTES: usize = 128 * 1024;
/// Soft serialized reply budget so Binder/pipe replies stay comfortably below `VpnLimits.MAX_REPLY` (1 MiB).
pub const MAX_IPC_REPLY_BYTES: usize = 512 * 1024;

const ALLOWED_ANDROID_UPDATE_STATES: &[&str] = &[
    "idle",
    "checking",
    "current",
    "available",
    "downloading",
    "ready",
    "installing",
    "error",
];

/// Platform JNI bridge implemented by `platform/android/runtime` in the UI process.
pub trait AndroidUiBridge: Send + Sync {
    /// Blocking call (worker thread only): sends UTF-8 JSON bytes over `VpnClient.request`.
    fn vpn_request(&self, payload: &[u8]) -> Result<Vec<u8>, String>;

    /// Blocking call (worker thread only): forwards `(action, serverUrl)` to `ApkUpdates.request`.
    fn android_update(&self, action: &str, server_url: &str) -> Result<String, String>;
}

static ANDROID_UI_BRIDGE: OnceLock<Arc<dyn AndroidUiBridge>> = OnceLock::new();
static LAST_UI_SERVER_META: Mutex<Option<ServerMeta>> = Mutex::new(None);

/// Register the Android UI-process JNI bridge once during `Native.init(app, vpnProcess = false)`.
pub fn register_android_ui_bridge(bridge: Arc<dyn AndroidUiBridge>) {
    let _ = ANDROID_UI_BRIDGE.set(bridge);
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn android_ui_bridge() -> Option<&'static Arc<dyn AndroidUiBridge>> {
    ANDROID_UI_BRIDGE.get()
}

fn remember_server_meta(snapshot: &NativeSnapshot) {
    if let Ok(mut guard) = LAST_UI_SERVER_META.lock() {
        *guard = Some(ServerMeta {
            server_url: snapshot.server_url.clone(),
            server_key: snapshot.server_key.clone(),
            has_default_server: snapshot.has_default_server,
            is_custom_server: snapshot.is_custom_server,
        });
    }
}

fn cached_ui_server_meta() -> ServerMeta {
    LAST_UI_SERVER_META
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiIpcRequest<'a> {
    request_id: u64,
    #[serde(flatten)]
    request: &'a Request,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncomingMeta {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    locale: Option<String>,
}

/// Wire reply returned by `Native.request` in `:vpn` and consumed by UI / `VpnClient`.
///
/// Snapshot replies also mirror top-level `requestId` and `state` alongside the nested `snapshot`
/// object so direct Binder callers (`VpnSupport.Wire.parse`, instrumentation tests) and typed UI
/// clients both read a single consistent format.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Snapshot {
        #[serde(rename = "requestId", default)]
        request_id: u64,
        #[serde(default)]
        state: NativeTunnelState,
        snapshot: NativeSnapshot,
    },
    Discovery {
        url: String,
        key: String,
    },
    ProductInfo {
        version: String,
        build: String,
    },
    Error {
        error: String,
        #[serde(rename = "requestId", default)]
        request_id: u64,
        #[serde(rename = "errorKind", default, skip_serializing_if = "Option::is_none")]
        error_kind: Option<NativeControlErrorKind>,
    },
    Traffic {
        #[serde(rename = "requestId")]
        request_id: u64,
        sample: Option<NativeTraffic>,
    },
    ResourceSource {
        source: EngineResourceSource,
    },
    UpdateServer {
        #[serde(rename = "serverUrl")]
        server_url: String,
    },
}

impl IpcResponse {
    fn from_response(response: Response) -> Self {
        match response {
            Response::Snapshot { snapshot } => Self::Snapshot {
                request_id: snapshot.request_id,
                state: snapshot.state,
                snapshot,
            },
            Response::Discovery { url, key } => Self::Discovery { url, key },
            Response::ProductInfo { version, build } => Self::ProductInfo { version, build },
            Response::Error {
                error,
                request_id,
                error_kind,
            } => Self::Error {
                error,
                request_id,
                error_kind,
            },
        }
    }
}

fn is_utility_request(req: &Request) -> bool {
    matches!(
        req,
        Request::DiscoverServer { .. }
            | Request::ProductInfo { .. }
            | Request::ScanSetupLink { .. }
    )
}

fn request_locale(req: &Request) -> Locale {
    let raw = match req {
        Request::Status { locale, .. }
        | Request::Login { locale, .. }
        | Request::Connect { locale }
        | Request::Disconnect { locale }
        | Request::Sync { locale }
        | Request::Logout { locale }
        | Request::Reporting { locale, .. }
        | Request::Diagnostics { locale, .. }
        | Request::SetServer { locale, .. }
        | Request::ResetServer { locale }
        | Request::DiscoverServer { locale, .. }
        | Request::ProductInfo { locale }
        | Request::ScanSetupLink { locale } => locale.as_deref(),
    };
    raw.map(Locale::parse).unwrap_or_default()
}

fn ui_error_response(
    request_id: u64,
    locale: Locale,
    utility: bool,
    message: String,
    error_kind: Option<NativeControlErrorKind>,
) -> Response {
    let localized = operator::localize_error(&message, locale);
    let kind = error_kind.unwrap_or(NativeControlErrorKind::Internal);
    if utility {
        return Response::Error {
            error: localized,
            request_id,
            error_kind: Some(kind),
        };
    }

    let server = cached_ui_server_meta();
    let mut snapshot = Snapshot::error_snapshot(!server.server_url.is_empty(), localized.clone());
    snapshot.request_id = request_id;
    snapshot.session_epoch = 0;
    snapshot.state = if kind == NativeControlErrorKind::Cancelled {
        dingo_core::types::TunnelState::Disconnected
    } else {
        dingo_core::types::TunnelState::Error
    };
    snapshot.error = Some(localized);
    snapshot.error_kind = Some(match kind {
        NativeControlErrorKind::InvalidRequest => ControlErrorKind::InvalidRequest,
        NativeControlErrorKind::Unconfigured => ControlErrorKind::Unconfigured,
        NativeControlErrorKind::Unauthorized => ControlErrorKind::Unauthorized,
        NativeControlErrorKind::Revoked => ControlErrorKind::Revoked,
        NativeControlErrorKind::Expired => ControlErrorKind::Expired,
        NativeControlErrorKind::StaleSession => ControlErrorKind::StaleSession,
        NativeControlErrorKind::Cancelled => ControlErrorKind::Cancelled,
        NativeControlErrorKind::Network => ControlErrorKind::Network,
        NativeControlErrorKind::Server => ControlErrorKind::Server,
        NativeControlErrorKind::Engine => ControlErrorKind::Engine,
        NativeControlErrorKind::Internal => ControlErrorKind::Internal,
    });
    Response::Snapshot {
        snapshot: NativeSnapshot::build(&snapshot, server, crate::baseline::Plan::FULL),
    }
}

/// UI-process entry point: routes a typed `Request` to `:vpn` via `AndroidUiBridge::vpn_request`
/// and decodes the typed `Response`, preserving request correlation and never leaking credentials.
pub fn dispatch_ui_request(bridge: &dyn AndroidUiBridge, payload: Request) -> Response {
    let request_id = next_request_id();
    let locale = request_locale(&payload);
    let utility = is_utility_request(&payload);

    let envelope = UiIpcRequest {
        request_id,
        request: &payload,
    };
    let mut wire = match serde_json::to_vec(&envelope) {
        Ok(bytes) => bytes,
        Err(_) => {
            return ui_error_response(
                request_id,
                locale,
                utility,
                "Failed to serialize Dingo request.".to_owned(),
                Some(NativeControlErrorKind::Internal),
            );
        }
    };

    let raw_reply = bridge.vpn_request(&wire);
    wire.zeroize();

    let reply_bytes = match raw_reply {
        Ok(bytes) => bytes,
        Err(err) => {
            return ui_error_response(
                request_id,
                locale,
                utility,
                err,
                Some(NativeControlErrorKind::Internal),
            );
        }
    };

    if reply_bytes.is_empty() {
        return ui_error_response(
            request_id,
            locale,
            utility,
            "Android background service returned an empty response.".to_owned(),
            Some(NativeControlErrorKind::Internal),
        );
    }

    let parsed: IpcResponse = match serde_json::from_slice(&reply_bytes) {
        Ok(resp) => resp,
        Err(_) => {
            return ui_error_response(
                request_id,
                locale,
                utility,
                "Android background service returned invalid JSON response.".to_owned(),
                Some(NativeControlErrorKind::Internal),
            );
        }
    };

    match parsed {
        IpcResponse::Snapshot { mut snapshot, .. } => {
            if snapshot.request_id == 0 {
                snapshot.request_id = request_id;
            }
            remember_server_meta(&snapshot);
            Response::Snapshot { snapshot }
        }
        IpcResponse::Discovery { url, key } => Response::Discovery { url, key },
        IpcResponse::ProductInfo { version, build } => Response::ProductInfo { version, build },
        IpcResponse::Error {
            error,
            request_id: reply_id,
            error_kind,
        } => {
            let effective_id = if reply_id != 0 { reply_id } else { request_id };
            ui_error_response(effective_id, locale, utility, error, error_kind)
        }
        IpcResponse::Traffic { .. }
        | IpcResponse::UpdateServer { .. }
        | IpcResponse::ResourceSource { .. } => ui_error_response(
            request_id,
            locale,
            utility,
            "Android background service returned invalid JSON response.".to_owned(),
            Some(NativeControlErrorKind::Internal),
        ),
    }
}

/// Parse and validate the JSON response returned by `net.xvv.dingo.update.ApkUpdates.request`.
pub fn parse_android_update_json(raw: &str) -> AndroidUpdateResponse {
    match serde_json::from_str::<AndroidUpdateResponse>(raw) {
        Ok(resp) if ALLOWED_ANDROID_UPDATE_STATES.contains(&resp.state.as_str()) => resp,
        Ok(_) => AndroidUpdateResponse::error("Android updater returned an unknown update state."),
        Err(_) => AndroidUpdateResponse::error("Android updater returned invalid JSON response."),
    }
}

/// Read the engine resource source from the `:vpn` process, or save `set` there first.
#[cfg(target_os = "android")]
pub(crate) fn engine_resource_source(set: Option<EngineResourceSource>) -> Result<String, String> {
    let bridge = android_ui_bridge().ok_or("Android runtime UI bridge is not initialized.")?;
    resource_source_over(bridge.as_ref(), set)
}

#[cfg(any(target_os = "android", test))]
fn resource_source_over(
    bridge: &dyn AndroidUiBridge,
    set: Option<EngineResourceSource>,
) -> Result<String, String> {
    let payload = match set {
        None => serde_json::json!({"action": "getEngineResourceSource"}),
        Some(source) => {
            serde_json::json!({"action": "setEngineResourceSource", "source": source})
        }
    };
    let bytes = bridge.vpn_request(payload.to_string().as_bytes())?;
    match serde_json::from_slice::<IpcResponse>(&bytes) {
        Ok(IpcResponse::ResourceSource { source }) => Ok(source.as_str().to_owned()),
        Ok(IpcResponse::Error { error, .. }) => Err(error),
        _ => Err("Android background service returned invalid JSON response.".to_owned()),
    }
}

/// `source` is what a set request asks for; absent on a get.
fn handle_resource_source(
    manager: &OperatorManager,
    action: &str,
    text: &str,
) -> Result<EngineResourceSource, String> {
    if action == "setEngineResourceSource" {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| "Invalid request payload.".to_owned())?;
        let source = EngineResourceSource::parse(value["source"].as_str().unwrap_or_default())?;
        manager.set_engine_resource_source(source)?;
        return Ok(source);
    }
    manager.engine_resource_source()
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn read_traffic(bridge: &dyn AndroidUiBridge) -> Option<NativeTraffic> {
    let id = next_request_id();
    let payload = serde_json::json!({"action": "traffic", "requestId": id});
    let bytes = bridge
        .vpn_request(&serde_json::to_vec(&payload).ok()?)
        .ok()?;
    match serde_json::from_slice::<IpcResponse>(&bytes).ok()? {
        IpcResponse::Traffic { request_id, sample } if request_id == id => sample,
        _ => None,
    }
}

fn query_vpn_update_server(bridge: &dyn AndroidUiBridge) -> Result<String, String> {
    let payload = br#"{"action":"updateServer"}"#;
    let reply = bridge.vpn_request(payload)?;
    if reply.is_empty() {
        return Err("Android background service returned an empty response.".to_owned());
    }
    match serde_json::from_slice::<IpcResponse>(&reply) {
        Ok(IpcResponse::UpdateServer { server_url }) => Ok(server_url),
        Ok(IpcResponse::Error { error, .. }) => Err(error),
        _ => Err("Android background service returned invalid JSON response.".to_owned()),
    }
}

/// UI-process entry point for `Dingo.androidUpdate(action)`.
///
/// Supplies the authoritative `serverUrl` from `:vpn`'s `OperatorManager::update_server()` and
/// never trusts JavaScript for update URLs. For network-fetching actions (`check`, `download`),
/// failing to resolve the server configuration returns an error instead of falling back to GitHub.
pub fn dispatch_android_update(
    bridge: &dyn AndroidUiBridge,
    action: AndroidUpdateAction,
) -> AndroidUpdateResponse {
    let requires_authoritative_server = matches!(
        action,
        AndroidUpdateAction::Check | AndroidUpdateAction::Download
    );
    let server_url = match query_vpn_update_server(bridge) {
        Ok(url) => url,
        Err(err) if requires_authoritative_server => return AndroidUpdateResponse::error(err),
        Err(_) => cached_ui_server_meta().server_url,
    };

    match bridge.android_update(action.as_str(), &server_url) {
        Ok(json) => parse_android_update_json(&json),
        Err(err) => AndroidUpdateResponse::error(err),
    }
}

fn encode_bounded_ipc_response(mut resp: IpcResponse) -> Vec<u8> {
    const FALLBACK: &[u8] =
        br#"{"kind":"error","error":"Failed to serialize Dingo response.","requestId":0,"errorKind":"internal"}"#;

    if let Ok(bytes) = serde_json::to_vec(&resp)
        && bytes.len() <= MAX_IPC_REPLY_BYTES
    {
        return bytes;
    }

    // If a full snapshot's flow list pushed the serialized reply past the Binder budget,
    // shrink `flows` to the newest subset and mark `partial = true` (disabling baseline
    // naming for the truncated view so the next poll can recover cleanly).
    if matches!(resp, IpcResponse::Snapshot { .. }) {
        if let IpcResponse::Snapshot { snapshot, .. } = &mut resp {
            snapshot.partial = true;
            snapshot.baseline = None;
            snapshot.reuse = None;
        }
        loop {
            let shrunk = match &mut resp {
                IpcResponse::Snapshot { snapshot, .. } => {
                    if let Some(flows) = snapshot.flows.as_mut()
                        && !flows.is_empty()
                    {
                        let next_len = flows.len() / 2;
                        flows.truncate(next_len);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !shrunk {
                break;
            }
            if let Ok(bytes) = serde_json::to_vec(&resp)
                && bytes.len() <= MAX_IPC_REPLY_BYTES
            {
                return bytes;
            }
        }
        if let IpcResponse::Snapshot { snapshot, .. } = &mut resp {
            snapshot.hours = Some(Vec::new());
        }
        if let Ok(bytes) = serde_json::to_vec(&resp)
            && bytes.len() <= MAX_IPC_REPLY_BYTES
        {
            return bytes;
        }
    }

    FALLBACK.to_vec()
}

/// `:vpn`-process entry point invoked by `Native.request(payload: ByteArray): ByteArray`.
///
/// Handles:
/// - All typed `Request` actions from the UI process (`status`, `login`, `connect`, `disconnect`,
///   `sync`, `logout`, `reporting`, `diagnostics`, `setServer`, `resetServer`, `discoverServer`,
///   `productInfo`, `scanSetupLink`)
/// - Direct system actions from Tile / Notification / Always-On (`{"action":"status"|"connect"|"disconnect"}`)
/// - Internal `traffic` reads of the live tunnel counters
/// - Internal `{"action":"updateServer"}` lookup for `Dingo.androidUpdate`
///
/// Never panics, never logs payloads, preserves `requestId`, and enforces Binder reply bounds.
pub fn handle_vpn_ipc_request(
    manager: &OperatorManager,
    baselines: &Baselines,
    raw_payload: &[u8],
) -> Vec<u8> {
    if raw_payload.is_empty() || raw_payload.len() > MAX_IPC_REQUEST_BYTES {
        return encode_bounded_ipc_response(IpcResponse::Error {
            error: "Invalid request payload.".to_owned(),
            request_id: 0,
            error_kind: Some(NativeControlErrorKind::InvalidRequest),
        });
    }

    let Ok(text) = std::str::from_utf8(raw_payload) else {
        return encode_bounded_ipc_response(IpcResponse::Error {
            error: "Invalid request payload.".to_owned(),
            request_id: 0,
            error_kind: Some(NativeControlErrorKind::InvalidRequest),
        });
    };

    let meta = serde_json::from_str::<IncomingMeta>(text).unwrap_or(IncomingMeta {
        action: None,
        request_id: 0,
        locale: None,
    });
    // UI requests normally carry a correlation id from `dispatch_ui_request`. Direct callers
    // such as the Binder/instrumentation path may send only `{ action }`, so assign the same
    // process-local id here instead of returning a snapshot with requestId 0.
    let request_id = if meta.request_id == 0 {
        next_request_id()
    } else {
        meta.request_id
    };
    let locale = meta
        .locale
        .as_deref()
        .map(Locale::parse)
        .unwrap_or_default();

    if meta.action.as_deref() == Some("traffic") {
        return encode_bounded_ipc_response(IpcResponse::Traffic {
            request_id,
            sample: NativeTraffic::read(manager, request_id),
        });
    }

    if let Some(action @ ("getEngineResourceSource" | "setEngineResourceSource")) =
        meta.action.as_deref()
    {
        return encode_bounded_ipc_response(match handle_resource_source(manager, action, text) {
            Ok(source) => IpcResponse::ResourceSource { source },
            Err(error) => IpcResponse::Error {
                error,
                request_id,
                error_kind: Some(NativeControlErrorKind::Internal),
            },
        });
    }

    if meta.action.as_deref() == Some("updateServer") {
        return match manager.update_server() {
            Ok(url) => encode_bounded_ipc_response(IpcResponse::UpdateServer {
                server_url: url.unwrap_or_default(),
            }),
            Err(err) => encode_bounded_ipc_response(IpcResponse::Error {
                error: operator::localize_error(&err, locale),
                request_id,
                error_kind: Some(NativeControlErrorKind::Internal),
            }),
        };
    }

    let parsed: Request = match serde_json::from_str(text) {
        Ok(req) => req,
        Err(_) => {
            return encode_bounded_ipc_response(IpcResponse::Error {
                error: operator::localize_error("Invalid request payload.", locale),
                request_id,
                error_kind: Some(NativeControlErrorKind::InvalidRequest),
            });
        }
    };

    let lists = parsed.lists();
    let (op_request, mut ctx) = parsed.into_operator_with_request_id(request_id);
    ctx.locale = locale;

    let op_response = manager.handle_request(op_request, ctx);
    let response = Response::from_operator(op_response, lists, baselines);
    encode_bounded_ipc_response(IpcResponse::from_response(response))
}

impl Request {
    pub(crate) fn into_operator_with_request_id(
        self,
        request_id: u64,
    ) -> (OperatorRequest, RequestContext) {
        let (action, mut ctx) = self.into_operator();
        ctx.request_id = request_id;
        (action, ctx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dingo_core::ProductInfo;
    use dingo_core::api::{ApiError, ControlApi, ServiceDiscovery};
    use dingo_core::config::OperatorConfigState;
    use dingo_core::host::HostBridge;
    use dingo_core::service::{Clock, DingoService, ServicePlatformPolicy};
    use dingo_core::storage::{
        MemoryOperatorOverrideStore, MemorySecretStore, MemoryStateStore,
    };
    use dingo_core::types::{
        ConfigApiResponse, DiagnosticConnection, DiscoveredService, HostRequest, HostResponse,
        LoginApiResponse, TrafficReport,
    };

    use super::*;

    struct DummyApi;
    impl ControlApi for DummyApi {
        fn login(&self, _: &str, _: &str, _: &str, _: &str) -> Result<LoginApiResponse, ApiError> {
            Err(ApiError::Unauthorized("unauthorized".into()))
        }
        fn get_config(&self, _: &str, _: &str) -> Result<ConfigApiResponse, ApiError> {
            Err(ApiError::Unauthorized("unauthorized".into()))
        }
        fn post_report(&self, _: &str, _: &str, _: &TrafficReport) -> Result<(), ApiError> {
            Ok(())
        }
        fn post_diagnostics(
            &self,
            _: &str,
            _: &str,
            _: &[DiagnosticConnection],
        ) -> Result<(), ApiError> {
            Ok(())
        }
        fn logout(&self, _: &str, _: &str) -> Result<(), ApiError> {
            Ok(())
        }
    }

    struct DummyDiscovery;
    impl ServiceDiscovery for DummyDiscovery {
        fn discover_service(&self, url: &str) -> Result<DiscoveredService, ApiError> {
            Ok(DiscoveredService {
                url: url.into(),
                key: "pub".into(),
            })
        }
    }

    struct DummyHost;
    impl HostBridge for DummyHost {
        fn request(&self, _: &HostRequest) -> HostResponse {
            HostResponse::default()
        }
    }

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            1_700_000_000_000
        }
    }

    fn test_manager(default_state: OperatorConfigState) -> OperatorManager {
        let override_store = Arc::new(MemoryOperatorOverrideStore::new(None));
        let default_clone = default_state.clone();
        OperatorManager::new_with_extras(
            override_store,
            Arc::new(move || default_clone.clone()),
            Arc::new(|op| {
                Arc::new(DingoService::new_with_options(
                    op,
                    Arc::new(DummyApi),
                    Arc::new(DummyHost),
                    Arc::new(MemoryStateStore::default()),
                    Arc::new(MemorySecretStore::new()),
                    Arc::new(FixedClock),
                    ServicePlatformPolicy::android(),
                    None,
                ))
            }),
            Arc::new(DummyDiscovery),
            Arc::new(|| ProductInfo {
                version: "1.6.5".into(),
                build: "17".into(),
            }),
            None,
        )
    }

    type AndroidUpdateHandler = dyn Fn(&str, &str) -> Result<String, String> + Send + Sync;

    struct LoopbackBridge {
        manager: Arc<OperatorManager>,
        baselines: Arc<Baselines>,
        update_handler: Box<AndroidUpdateHandler>,
    }

    impl AndroidUiBridge for LoopbackBridge {
        fn vpn_request(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
            Ok(handle_vpn_ipc_request(
                &self.manager,
                &self.baselines,
                payload,
            ))
        }

        fn android_update(&self, action: &str, server_url: &str) -> Result<String, String> {
            (self.update_handler)(action, server_url)
        }
    }

    #[test]
    fn vpn_ipc_echoes_request_id_top_level_and_in_snapshot_and_survives_bad_json() {
        let manager = test_manager(OperatorConfigState::Unconfigured("unset".into()));
        let baselines = Baselines::new();
        baselines.seed_process_namespace(0x1234_5678);

        // Exact shape sent by VpnBinderStatusTest.kt (includes extra `diagnostics: false`).
        let raw = br#"{"requestId":1650001,"action":"status","diagnostics":false}"#;
        let reply = handle_vpn_ipc_request(&manager, &baselines, raw);
        let json: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(json["kind"], "snapshot");
        assert_eq!(json["requestId"], 1_650_001);
        assert_eq!(json["state"], "disconnected");
        assert_eq!(json["snapshot"]["requestId"], 1_650_001);
        assert_eq!(json["snapshot"]["state"], "disconnected");

        let raw = br#"{"requestId":99,"action":"traffic"}"#;
        let reply = handle_vpn_ipc_request(&manager, &baselines, raw);
        let json: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"kind":"traffic", "requestId":99, "sample":null})
        );

        // Malformed action returns error without crashing.
        let bad = handle_vpn_ipc_request(&manager, &baselines, br#"{"action":"no-such-action"}"#);
        let bad_json: serde_json::Value = serde_json::from_slice(&bad).unwrap();
        assert_eq!(bad_json["kind"], "error");
        assert_eq!(bad_json["errorKind"], "invalidRequest");
    }

    #[test]
    fn engine_resource_source_is_read_and_saved_in_the_vpn_process() {
        let dir = std::env::temp_dir().join(format!("dingo-ipc-source-{}", std::process::id()));
        let store = dingo_core::storage::ResourceSourceStore::new(&dir);
        let bridge = LoopbackBridge {
            manager: Arc::new(
                test_manager(OperatorConfigState::Unconfigured("unset".into()))
                    .with_resource_source_store(store.clone()),
            ),
            baselines: Arc::new(Baselines::new()),
            update_handler: Box::new(|_, _| Err("unused".into())),
        };
        assert_eq!(resource_source_over(&bridge, None).as_deref(), Ok("dingo"));
        let direct = Some(EngineResourceSource::Direct);
        assert_eq!(resource_source_over(&bridge, direct).as_deref(), Ok("direct"));
        assert_eq!(resource_source_over(&bridge, None).as_deref(), Ok("direct"));
        let bad = bridge
            .vpn_request(br#"{"action":"setEngineResourceSource","source":"proxy"}"#)
            .unwrap();
        let bad: serde_json::Value = serde_json::from_slice(&bad).unwrap();
        assert_eq!(bad["kind"], "error");
        assert_eq!(store.load(), Ok(EngineResourceSource::Direct));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ui_bridge_round_trip_preserves_correlation_and_handles_vpn_client_errors() {
        let manager = Arc::new(test_manager(OperatorConfigState::Unconfigured(
            "unset".into(),
        )));
        let baselines = Arc::new(Baselines::new());
        let bridge = LoopbackBridge {
            manager,
            baselines,
            update_handler: Box::new(|action, server| {
                Ok(serde_json::json!({
                    "state": if action == "status" { "idle" } else { "current" },
                    "version": "1.6.5",
                    "notes": server
                })
                .to_string())
            }),
        };

        assert!(read_traffic(&bridge).is_none());
        let Response::Snapshot { snapshot } = dispatch_ui_request(
            &bridge,
            Request::Status {
                locale: Some("en".into()),
                baseline: None,
            },
        ) else {
            panic!("expected snapshot")
        };
        assert_ne!(snapshot.request_id, 0);
        assert_eq!(snapshot.state, NativeTunnelState::Disconnected);

        let Response::ProductInfo { version, build } =
            dispatch_ui_request(&bridge, Request::ProductInfo { locale: None })
        else {
            panic!("expected productInfo")
        };
        assert_eq!((version.as_str(), build.as_str()), ("1.6.5", "17"));

        // Android update check receives empty serverUrl when unconfigured (official release).
        let upd = dispatch_android_update(&bridge, AndroidUpdateAction::Check);
        assert_eq!(upd.state, "current");
        assert_eq!(upd.notes.as_deref(), Some(""));
    }

    #[test]
    fn ui_wraps_cancelled_vpn_client_error_into_disconnected_snapshot() {
        struct CancelledBridge;
        impl AndroidUiBridge for CancelledBridge {
            fn vpn_request(&self, _: &[u8]) -> Result<Vec<u8>, String> {
                Ok(serde_json::json!({
                    "kind": "error",
                    "error": "VPN permission was not granted; the connection was cancelled.",
                    "requestId": 0,
                    "errorKind": "cancelled"
                })
                .to_string()
                .into_bytes())
            }
            fn android_update(&self, _: &str, _: &str) -> Result<String, String> {
                Err("unused".into())
            }
        }

        let Response::Snapshot { snapshot } =
            dispatch_ui_request(&CancelledBridge, Request::Connect { locale: None })
        else {
            panic!("non-utility error must wrap into Snapshot so client.ts handles errorKind")
        };
        assert_ne!(snapshot.request_id, 0);
        assert_eq!(snapshot.session_epoch, 0);
        assert_eq!(snapshot.state, NativeTunnelState::Disconnected);
        assert_eq!(snapshot.error_kind, Some(NativeControlErrorKind::Cancelled));
    }

    #[test]
    fn android_update_reply_keeps_the_error_code_and_a_cancelled_install_stays_ready() {
        let cancelled = parse_android_update_json(
            r#"{"state":"ready","version":"1.7.0","received":1,"total":1,"error":null,"notes":null,"code":"installCancelled"}"#,
        );
        assert_eq!(cancelled.state, "ready");
        assert_eq!(cancelled.error, None);
        assert_eq!(cancelled.code.as_deref(), Some("installCancelled"));

        let failed = parse_android_update_json(
            r#"{"state":"error","error":"Not enough storage space to install the update.","code":"installStorage"}"#,
        );
        assert_eq!(failed.state, "error");
        assert_eq!(failed.code.as_deref(), Some("installStorage"));

        // An older updater that sends no code still parses, with none.
        assert_eq!(parse_android_update_json(r#"{"state":"idle"}"#).code, None);
        assert_eq!(AndroidUpdateResponse::error("x").code, None);
    }

    #[test]
    fn android_update_fails_closed_when_server_settings_cannot_be_read() {
        let called = Arc::new(AtomicUsize::new(0));
        let called_c = Arc::clone(&called);

        struct BrokenVpnBridge(Arc<AtomicUsize>);
        impl AndroidUiBridge for BrokenVpnBridge {
            fn vpn_request(&self, _: &[u8]) -> Result<Vec<u8>, String> {
                Err("Could not reach Dingo's background service.".into())
            }
            fn android_update(&self, _: &str, _: &str) -> Result<String, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(r#"{"state":"idle"}"#.into())
            }
        }

        let bridge = BrokenVpnBridge(called_c);
        let check = dispatch_android_update(&bridge, AndroidUpdateAction::Check);
        assert_eq!(check.state, "error");
        assert_eq!(called.load(Ordering::SeqCst), 0);

        let dl = dispatch_android_update(&bridge, AndroidUpdateAction::Download);
        assert_eq!(dl.state, "error");
        assert_eq!(called.load(Ordering::SeqCst), 0);

        // Non-network status still reaches ApkUpdates cleanly.
        let status = dispatch_android_update(&bridge, AndroidUpdateAction::Status);
        assert_eq!(status.state, "idle");
        assert_eq!(called.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn baseline_process_namespaces_do_not_collide_across_restarts() {
        let first = Baselines::new();
        first.seed_process_namespace(0x0000_0042);
        let second = Baselines::new();
        second.seed_process_namespace(0x0000_0099);

        let mut snap = Snapshot::disconnected(true);
        snap.session_epoch = 1;
        snap.account = Some("a@b.test".into());
        let snap = Arc::new(snap);
        let meta = ServerMeta::default();

        let id1 = first.plan(None, &snap, &meta).baseline.unwrap();
        let id2 = second.plan(Some(id1), &snap, &meta);
        assert!(id2.hours && id2.flows && id2.reuse.is_none());
        let next = id2.baseline.unwrap();
        assert_ne!(id1, next);
        assert!(next < (1u64 << 53));
    }
}
