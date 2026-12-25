//! Operator setup lifecycle, atomic server override resolution, unauthenticated service discovery,
//! QR setup link scanning, product info reporting, safe service switching, stale-request
//! suppression, and top-level `Dingo.request` metadata attachment.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ProductInfo;
use crate::api::{ApiError, ServiceDiscovery, UreqApiClient};
use crate::config::{
    OperatorConfig, OperatorConfigState, parse_operator_pair, resolve_operator_config,
};
use crate::coordination::SharedCoordinationStore;
use crate::host::{HostBridge, default_host_bridge};
use crate::i18n::{self, Locale};
use crate::service::{DingoService, ServicePlatformPolicy, SystemClock};
use crate::storage::{
    FileOperatorOverrideStore, FileStateStore, OperatorOverrideStore, PersistedOperatorOverride,
    PinSource, ResourceSourceStore, SecretStore, StorageScope, default_secret_store, resolve_bundle_id,
};
use crate::types::{
    ClientRequest, ControlErrorKind, DiscoveredService, EngineResourceSource, Snapshot,
    classify_control_error,
};

/// Server metadata attached to each operator snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerMeta {
    pub server_url: String,
    pub server_key: String,
    pub has_default_server: bool,
    pub is_custom_server: bool,
}

/// Resolved effective operator configuration paired with its public UI metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOperator {
    pub state: OperatorConfigState,
    pub meta: ServerMeta,
}

impl ResolvedOperator {
    fn from_default(default_state: OperatorConfigState) -> Self {
        let meta = match &default_state {
            OperatorConfigState::Configured(cfg) => ServerMeta {
                server_url: cfg.api_url.clone(),
                server_key: cfg.config_key_b64(),
                has_default_server: true,
                is_custom_server: false,
            },
            OperatorConfigState::Unconfigured(_) | OperatorConfigState::Misconfigured(_) => {
                ServerMeta::default()
            }
        };
        Self {
            state: default_state,
            meta,
        }
    }

    fn from_override(cfg: OperatorConfig, has_default_server: bool) -> Self {
        let meta = ServerMeta {
            server_url: cfg.api_url.clone(),
            server_key: cfg.config_key_b64(),
            has_default_server,
            is_custom_server: true,
        };
        Self {
            state: OperatorConfigState::Configured(cfg),
            meta,
        }
    }
}

/// Resolve effective operator configuration with priority:
/// `persisted explicit user override > operator defaults (env/build/Info.plist pair) > none`.
///
/// An unreadable or invalid persisted override does NOT silently fall back to defaults so a
/// corrupted/tampered file or transient I/O error is surfaced explicitly until repaired or reset.
pub fn resolve_effective_operator(
    override_load: Result<Option<PersistedOperatorOverride>, String>,
    default_state: OperatorConfigState,
) -> ResolvedOperator {
    let has_default = default_state.is_configured();
    match override_load {
        Ok(Some(ov)) => {
            if !ov.is_supported_version() {
                return ResolvedOperator {
                    state: OperatorConfigState::Misconfigured(
                        "Saved server configuration uses an unsupported version.".to_owned(),
                    ),
                    meta: ServerMeta {
                        has_default_server: has_default,
                        is_custom_server: true,
                        ..ServerMeta::default()
                    },
                };
            }
            match parse_operator_pair(&ov.url, &ov.public_key) {
                Ok(cfg) => ResolvedOperator::from_override(cfg, has_default),
                Err(reason) => {
                    let clean = format_server_validation_error(&reason, Locale::En);
                    ResolvedOperator {
                        state: OperatorConfigState::Misconfigured(format!(
                            "Saved server configuration is invalid: {clean}"
                        )),
                        meta: ServerMeta {
                            has_default_server: has_default,
                            is_custom_server: true,
                            ..ServerMeta::default()
                        },
                    }
                }
            }
        }
        Err(_) => ResolvedOperator {
            state: OperatorConfigState::Misconfigured(
                "Failed to read saved server configuration.".to_owned(),
            ),
            meta: ServerMeta {
                has_default_server: has_default,
                is_custom_server: true,
                ..ServerMeta::default()
            },
        },
        Ok(None) => ResolvedOperator::from_default(default_state),
    }
}

struct ActiveService {
    generation: u64,
    service: Arc<DingoService>,
    resolved: ResolvedOperator,
}

#[derive(Default)]
struct GateState {
    active: Option<ActiveService>,
    in_flight: usize,
    switching: bool,
    last_snapshot: Option<Arc<Snapshot>>,
}

struct SharedGate {
    state: Mutex<GateState>,
    condvar: Condvar,
}

impl Default for SharedGate {
    fn default() -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            condvar: Condvar::new(),
        }
    }
}

struct InFlightGuard {
    gate: Arc<SharedGate>,
    armed: bool,
}

impl InFlightGuard {
    fn new(gate: Arc<SharedGate>) -> Self {
        Self { gate, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut g) = self.gate.state.lock() {
            g.in_flight = g.in_flight.saturating_sub(1);
            if g.in_flight == 0 {
                self.gate.condvar.notify_all();
            }
        }
    }
}

struct SwitchingGuard {
    gate: Arc<SharedGate>,
    armed: bool,
}

impl SwitchingGuard {
    fn new(gate: Arc<SharedGate>) -> Self {
        Self { gate, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SwitchingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut g) = self.gate.state.lock() {
            g.switching = false;
            self.gate.condvar.notify_all();
        }
    }
}

type DefaultProvider = dyn Fn() -> OperatorConfigState + Send + Sync;
type ServiceBuilder = dyn Fn(OperatorConfigState) -> Arc<DingoService> + Send + Sync;
type ProductInfoProvider = dyn Fn() -> ProductInfo + Send + Sync;

/// Owns the active `DingoService`, serializes server switches (`setServer` / `resetServer`),
/// provides pre-trust `discoverServer` and `productInfo` actions,
/// ensures retired services are logged out synchronously and dropped without lingering strong
/// references, and suppresses stale in-flight request responses across switches.
pub struct OperatorManager {
    override_store: Arc<dyn OperatorOverrideStore>,
    default_provider: Arc<DefaultProvider>,
    service_builder: Arc<ServiceBuilder>,
    discovery: Arc<dyn ServiceDiscovery>,
    product_info_provider: Arc<ProductInfoProvider>,
    coordination: Option<SharedCoordinationStore>,
    resource_sources: Option<ResourceSourceStore>,
    switch_lock: Mutex<()>,
    gate: Arc<SharedGate>,
}

/// NSH-independent actions. Credentials can only reach the authenticated service path.
pub enum OperatorRequest {
    Service(ClientRequest),
    SetServer {
        url: String,
        public_key: String,
        source: PinSource,
    },
    ResetServer,
    DiscoverServer {
        url: String,
    },
    ProductInfo,
    ScanSetupLink,
}

#[derive(Debug)]
pub enum OperatorResponse {
    Snapshot {
        snapshot: Arc<Snapshot>,
        server: ServerMeta,
    },
    Discovery(DiscoveredService),
    ProductInfo(ProductInfo),
    Error {
        error: String,
        request_id: u64,
        error_kind: ControlErrorKind,
    },
}

/// Correlation and presentation belong to the caller, including when serving a cached snapshot.
#[derive(Clone, Copy)]
pub struct RequestContext {
    pub request_id: u64,
    pub locale: Locale,
}

impl RequestContext {
    fn snapshot(
        self,
        mut snapshot: Arc<Snapshot>,
        error_override: Option<(&str, ControlErrorKind)>,
        server: ServerMeta,
    ) -> OperatorResponse {
        // Most replies already have the right id. Copy on write only for another reader,
        // a translated message, or an operator error superseding the service error.
        if snapshot.request_id != self.request_id {
            Arc::make_mut(&mut snapshot).request_id = self.request_id;
        }
        if let Some((message, kind)) = error_override {
            let result = Arc::make_mut(&mut snapshot);
            result.error_kind = Some(kind);
            result.error = Some(localize_error(message, self.locale));
        } else if let Some(message) = snapshot.error.as_deref()
            && (snapshot.error_kind.is_none() || self.locale != Locale::En)
        {
            let kind = snapshot
                .error_kind
                .unwrap_or_else(|| classify_control_error(message));
            let localized = localize_error(message, self.locale);
            let result = Arc::make_mut(&mut snapshot);
            result.error_kind = Some(kind);
            result.error = Some(localized);
        }
        OperatorResponse::Snapshot { snapshot, server }
    }

    fn operator_error(self, message: &str, server: ServerMeta) -> OperatorResponse {
        self.snapshot(
            Arc::new(Snapshot::error_snapshot(false, message)),
            None,
            server,
        )
    }

    fn utility_error(self, message: &str, error_kind: ControlErrorKind) -> OperatorResponse {
        OperatorResponse::Error {
            error: localize_error(message, self.locale),
            request_id: self.request_id,
            error_kind,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ActionEnvelope {
    action: Value,
    request_id: Value,
    locale: Value,
    url: Value,
    public_key: Value,
    source: Value,
}

enum PersistOp {
    Save(PersistedOperatorOverride),
    Clear,
}

impl OperatorManager {
    /// Construct a manager with explicit stores and factories (used for deterministic tests).
    pub fn new(
        override_store: Arc<dyn OperatorOverrideStore>,
        default_provider: Arc<DefaultProvider>,
        service_builder: Arc<ServiceBuilder>,
    ) -> Self {
        Self::new_with_extras(
            override_store,
            default_provider,
            service_builder,
            Arc::new(UreqApiClient::new()),
            Arc::new(crate::product_info),
            None,
        )
    }

    /// Construct a manager with explicit discovery, product-info, and shared coordination overrides
    /// (for deterministic tests of discovery, QR forwarding, productInfo, and iOS cross-process
    /// epoch synchronization).
    pub fn new_with_extras(
        override_store: Arc<dyn OperatorOverrideStore>,
        default_provider: Arc<DefaultProvider>,
        service_builder: Arc<ServiceBuilder>,
        discovery: Arc<dyn ServiceDiscovery>,
        product_info_provider: Arc<ProductInfoProvider>,
        coordination: Option<SharedCoordinationStore>,
    ) -> Self {
        Self {
            override_store,
            default_provider,
            service_builder,
            discovery,
            product_info_provider,
            coordination,
            resource_sources: None,
            switch_lock: Mutex::new(()),
            gate: Arc::new(SharedGate::default()),
        }
    }

    /// Construct the production manager using `DINGO_DATA_DIR` / iOS App Group / `nsh_data_dir`,
    /// bundle-scoped override persistence, platform operator defaults, and the real `DingoService`.
    pub fn new_default(nsh_data_dir: Option<PathBuf>) -> Self {
        let data_dir = FileStateStore::default_app_dir_with_nsh(nsh_data_dir);
        let bundle_id = resolve_bundle_id();
        let override_store: Arc<dyn OperatorOverrideStore> =
            Arc::new(FileOperatorOverrideStore::new(data_dir.clone(), &bundle_id));
        let default_provider: Arc<DefaultProvider> = Arc::new(resolve_operator_config);
        let coordination = cfg!(any(target_os = "ios", target_os = "android"))
            .then(|| SharedCoordinationStore::new(&data_dir));
        let coord_for_builder = coordination.clone();
        let resource_sources = ResourceSourceStore::new(&data_dir);
        let sources_for_builder = resource_sources.clone();
        let service_builder: Arc<ServiceBuilder> = Arc::new(move |operator| {
            let scope = StorageScope::new(bundle_id.clone(), &operator);
            let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
            let secret_store: Arc<dyn SecretStore> =
                Arc::from(default_secret_store(data_dir.clone(), scope));
            let api = Arc::new(UreqApiClient::new());
            let host: Arc<dyn HostBridge> = Arc::from(default_host_bridge());
            let clock = Arc::new(SystemClock);
            Arc::new(
                DingoService::new_with_options(
                    operator,
                    api,
                    host,
                    state_store,
                    secret_store,
                    clock,
                    ServicePlatformPolicy::for_current_target(),
                    coord_for_builder.clone(),
                )
                .with_resource_source_store(sources_for_builder.clone()),
            )
        });
        Self::new_with_extras(
            override_store,
            default_provider,
            service_builder,
            Arc::new(UreqApiClient::new()),
            Arc::new(crate::product_info),
            coordination,
        )
        .with_resource_source_store(resource_sources)
    }

    /// Persist the device's engine resource source in `store`.
    pub fn with_resource_source_store(mut self, store: ResourceSourceStore) -> Self {
        self.resource_sources = Some(store);
        self
    }

    /// Where the engine downloads its rule sets and geodata from on this device.
    pub fn engine_resource_source(&self) -> Result<EngineResourceSource, String> {
        self.resource_source_store()?.load()
    }

    /// Save the engine resource source and hand it to a running engine, whose next download uses
    /// it. An error after saving means only the running engine still has the old one.
    pub fn set_engine_resource_source(&self, source: EngineResourceSource) -> Result<(), String> {
        self.resource_source_store()?.save(source)?;
        // Without a service yet there may still be a tunnel from an earlier app process.
        self.ensure_initialized().map_err(str::to_owned)?;
        let (service, _in_flight) = {
            let mut gate = self
                .gate
                .state
                .lock()
                .map_err(|_| "Dingo internal operator lock failed.".to_owned())?;
            // A server switch ends the tunnel; the next connect reads the saved value.
            let Some(active) = gate.active.as_ref().filter(|_| !gate.switching) else {
                return Ok(());
            };
            let service = Arc::clone(&active.service);
            gate.in_flight += 1;
            (service, InFlightGuard::new(Arc::clone(&self.gate)))
        };
        let applied = service.apply_resource_source();
        drop(service);
        applied
    }

    fn resource_source_store(&self) -> Result<&ResourceSourceStore, String> {
        self.resource_sources
            .as_ref()
            .ok_or_else(|| "Engine resource settings are unavailable.".to_owned())
    }

    /// The Dingo server in use (`Ok(Some(url))`) or none (`Ok(None)`), loading the settings first if
    /// needed. Unlike [`Self::cached_server_meta`], settings that cannot be loaded are an error and
    /// not "no server": update downloads must never take that for a reason to go to the official
    /// source. Performs disk I/O and Keychain lookups: call it off the UI thread.
    pub fn update_server(&self) -> Result<Option<String>, String> {
        self.ensure_initialized().map_err(str::to_owned)?;
        let url = self.cached_server_meta().server_url;
        Ok((!url.trim().is_empty()).then_some(url))
    }

    /// Reconcile the active service's cached host state after an external tunnel event
    /// (e.g. Android `VpnService.onRevoke` or local expiry teardown) without initializing a new
    /// service if none has been created yet.
    pub fn reconcile_host_state(&self) {
        let svc = self
            .gate
            .state
            .lock()
            .ok()
            .and_then(|g| g.active.as_ref().map(|a| Arc::clone(&a.service)));
        if let Some(svc) = svc {
            svc.reconcile_host_state();
        }
    }

    /// Return the currently cached `ServerMeta` without performing disk I/O or initialization.
    pub fn cached_server_meta(&self) -> ServerMeta {
        self.gate
            .state
            .lock()
            .ok()
            .and_then(|g| g.active.as_ref().map(|a| a.resolved.meta.clone()))
            .unwrap_or_default()
    }

    /// Only sample a live service. A server switch discards the result without delaying the switch.
    pub fn traffic(&self, request_id: u64) -> Option<crate::types::HostResponse> {
        let service = {
            let gate = self.gate.state.try_lock().ok()?;
            if gate.switching {
                return None;
            }
            Arc::clone(&gate.active.as_ref()?.service)
        };
        let sample = service.traffic(request_id)?;
        let gate = self.gate.state.try_lock().ok()?;
        (!gate.switching && Arc::ptr_eq(&gate.active.as_ref()?.service, &service)).then_some(sample)
    }

    /// Execute a typed request without serializing credentials or telemetry.
    pub fn handle_request(
        &self,
        request: OperatorRequest,
        ctx: RequestContext,
    ) -> OperatorResponse {
        match request {
            OperatorRequest::Service(request) => {
                let is_status = matches!(request, ClientRequest::Status);
                self.handle_service_request(is_status, ctx, |svc| {
                    svc.handle_request_with_context(request, ctx.request_id)
                })
            }
            OperatorRequest::SetServer {
                url,
                public_key,
                source,
            } => self.handle_set_server(Some((&url, &public_key)), source, ctx),
            OperatorRequest::ResetServer => self.handle_reset_server(ctx),
            OperatorRequest::DiscoverServer { url } => self.handle_discover_server(&url, ctx),
            OperatorRequest::ProductInfo => {
                OperatorResponse::ProductInfo((self.product_info_provider)())
            }
            // Older bundles expect a utility reply. Only a mounted camera view can scan.
            OperatorRequest::ScanSetupLink => {
                ctx.utility_error("QR scanner unavailable.", ControlErrorKind::Internal)
            }
        }
    }

    /// Compatibility adapter for callers that still exchange JSON snapshots and utility replies.
    pub fn handle_request_json(&self, raw: &str) -> String {
        let env = serde_json::from_str::<ActionEnvelope>(raw).unwrap_or_default();
        let ctx = RequestContext {
            request_id: env.request_id.as_u64().unwrap_or_default(),
            locale: env.locale.as_str().map(Locale::parse).unwrap_or_default(),
        };
        let response = match env.action.as_str() {
            Some("discoverServer") => match env.url.as_str() {
                Some(url) => self.handle_discover_server(url, ctx),
                None => ctx.utility_error(
                    "Server URL must be a string.",
                    ControlErrorKind::InvalidRequest,
                ),
            },
            Some("scanSetupLink") => self.handle_request(OperatorRequest::ScanSetupLink, ctx),
            Some("productInfo") => self.handle_request(OperatorRequest::ProductInfo, ctx),
            Some("setServer") => self.handle_set_server(
                env.url.as_str().zip(env.public_key.as_str()),
                PinSource::parse_optional(env.source.as_str()),
                ctx,
            ),
            Some("resetServer") => self.handle_reset_server(ctx),
            action => self.handle_service_request(action == Some("status"), ctx, |svc| {
                svc.handle_payload(raw)
            }),
        };
        response.to_json(ctx.locale)
    }

    fn handle_discover_server(&self, url: &str, ctx: RequestContext) -> OperatorResponse {
        // Discovery never initializes the account service or persists a pin before confirmation.
        match self.discovery.discover_service(url) {
            Ok(found) => OperatorResponse::Discovery(found),
            Err(ApiError::Protocol(reason)) => ctx.utility_error(
                &format_server_validation_error(&reason, Locale::En),
                ControlErrorKind::InvalidRequest,
            ),
            Err(ApiError::Network(message)) => {
                ctx.utility_error(&message, ControlErrorKind::Network)
            }
            Err(ApiError::Unauthorized(message)) => {
                ctx.utility_error(&message, ControlErrorKind::Unauthorized)
            }
            Err(err @ ApiError::HttpStatus { .. }) => {
                ctx.utility_error(&err.user_message(), ControlErrorKind::Server)
            }
        }
    }

    fn build_service(
        &self,
        state: OperatorConfigState,
        publish_epoch: bool,
    ) -> Arc<DingoService> {
        let svc = (self.service_builder)(state);
        if publish_epoch {
            svc.publish_current_session_epoch(self.coordination.as_ref());
        } else {
            svc.reconcile_initial_shared_epoch(self.coordination.as_ref());
        }
        DingoService::start_realtime(&svc);
        svc
    }

    fn ensure_initialized(&self) -> Result<(), &'static str> {
        {
            let g = self
                .gate
                .state
                .lock()
                .map_err(|_| "Dingo internal operator lock failed.")?;
            if g.active.is_some() {
                return Ok(());
            }
        }

        let _switch = self
            .switch_lock
            .lock()
            .map_err(|_| "Dingo internal operator lock failed.")?;
        self.ensure_initialized_under_switch_lock()
    }

    fn ensure_initialized_under_switch_lock(&self) -> Result<(), &'static str> {
        {
            let g = self
                .gate
                .state
                .lock()
                .map_err(|_| "Dingo internal operator lock failed.")?;
            if g.active.is_some() {
                return Ok(());
            }
        }

        let resolved =
            resolve_effective_operator(self.override_store.load(), (self.default_provider)());
        let svc = self.build_service(resolved.state.clone(), false);
        let mut g = self
            .gate
            .state
            .lock()
            .map_err(|_| "Dingo internal operator lock failed.")?;
        if g.active.is_none() {
            g.active = Some(ActiveService {
                generation: 1,
                service: svc,
                resolved,
            });
        }
        Ok(())
    }

    fn handle_service_request(
        &self,
        is_status: bool,
        ctx: RequestContext,
        execute: impl FnOnce(&DingoService) -> Snapshot,
    ) -> OperatorResponse {
        if let Err(err) = self.ensure_initialized() {
            return ctx.operator_error(err, self.cached_server_meta());
        }

        let (generation, mut guard, svc, meta) = {
            let Ok(mut g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            let Some(active) = g.active.as_ref() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            if g.switching {
                let meta = active.resolved.meta.clone();
                let configured = active.resolved.state.is_configured();
                let base = g
                    .last_snapshot
                    .clone()
                    .unwrap_or_else(|| Arc::new(Snapshot::disconnected(configured)));
                let err_override = if is_status {
                    None
                } else {
                    Some((
                        "Server configuration switch is currently in progress; please retry.",
                        ControlErrorKind::StaleSession,
                    ))
                };
                drop(g);
                return ctx.snapshot(base, err_override, meta);
            }
            let generation = active.generation;
            let svc = Arc::clone(&active.service);
            let meta = active.resolved.meta.clone();
            g.in_flight += 1;
            let guard = InFlightGuard::new(Arc::clone(&self.gate));
            (generation, guard, svc, meta)
        };

        let snapshot = Arc::new(execute(&svc));
        drop(svc);

        let Ok(mut g) = self.gate.state.lock() else {
            guard.disarm();
            return ctx.operator_error("Dingo internal operator lock failed.", meta);
        };
        g.in_flight = g.in_flight.saturating_sub(1);
        guard.disarm();
        if g.in_flight == 0 {
            self.gate.condvar.notify_all();
        }

        let current_gen = g.active.as_ref().map(|a| a.generation).unwrap_or(0);
        if g.switching || current_gen != generation {
            while g.switching {
                match self.gate.condvar.wait(g) {
                    Ok(next) => g = next,
                    Err(_) => {
                        return ctx.operator_error(
                            "Dingo internal operator lock failed.",
                            ServerMeta::default(),
                        );
                    }
                }
            }
            let (new_meta, new_configured) = g
                .active
                .as_ref()
                .map(|a| (a.resolved.meta.clone(), a.resolved.state.is_configured()))
                .unwrap_or_else(|| (ServerMeta::default(), false));
            let base = g
                .last_snapshot
                .clone()
                .unwrap_or_else(|| Arc::new(Snapshot::disconnected(new_configured)));
            let err_override = if is_status {
                None
            } else {
                Some((
                    "Server configuration changed while the request was in progress; please retry.",
                    ControlErrorKind::StaleSession,
                ))
            };
            drop(g);
            return ctx.snapshot(base, err_override, new_meta);
        }

        let latest_meta = g
            .active
            .as_ref()
            .map(|a| a.resolved.meta.clone())
            .unwrap_or(meta);
        // A rejected IPC reply is specific to this caller. It must not become the
        // cached response served to another reader while the server is switching.
        if snapshot.error_kind != Some(ControlErrorKind::StaleSession)
            && g.last_snapshot.as_ref().is_none_or(|last| last.session_epoch <= snapshot.session_epoch)
        {
            g.last_snapshot = Some(Arc::clone(&snapshot));
        }
        drop(g);

        ctx.snapshot(snapshot, None, latest_meta)
    }

    fn handle_set_server(
        &self,
        pair: Option<(&str, &str)>,
        pin_source: PinSource,
        ctx: RequestContext,
    ) -> OperatorResponse {
        let Ok(_switch) = self.switch_lock.lock() else {
            return ctx.operator_error(
                "Dingo internal operator lock failed.",
                self.cached_server_meta(),
            );
        };
        if let Err(err) = self.ensure_initialized_under_switch_lock() {
            return ctx.operator_error(err, self.cached_server_meta());
        }

        let Some((raw_url, raw_key)) = pair else {
            return self.current_status_with_error(
                Some("Server URL and public key must be strings."),
                ctx,
            );
        };

        let target = match parse_operator_pair(raw_url, raw_key) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let msg = format_server_validation_error(&reason, Locale::En);
                return self.current_status_with_error(Some(&msg), ctx);
            }
        };

        let has_default = (self.default_provider)().is_configured();
        let persisted = PersistedOperatorOverride::new_with_source(
            target.api_url.clone(),
            target.config_key_b64(),
            pin_source,
        );

        let (same_server, already_custom, current_meta) = {
            let Ok(g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            let Some(active) = g.active.as_ref() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            let same = active.resolved.state.as_configured() == Some(&target);
            (
                same,
                active.resolved.meta.is_custom_server,
                active.resolved.meta.clone(),
            )
        };

        if same_server {
            // Preserve existing manual/link pin provenance when setting identical (url, key),
            // and never downgrade an explicit manual/link pin to `discovered`.
            if !already_custom {
                if self.override_store.save(&persisted).is_err() {
                    return self.current_status_with_error(
                        Some("Failed to save server configuration."),
                        ctx,
                    );
                }
                if let Ok(mut g) = self.gate.state.lock()
                    && let Some(active) = g.active.as_mut()
                {
                    active.resolved.meta.is_custom_server = true;
                    active.resolved.meta.has_default_server = has_default;
                }
            } else {
                // Upgrade an existing `discovered` pin to `manual`/`link` if explicitly re-pinned,
                // while never downgrading `manual`/`link` to `discovered`.
                if pin_source != PinSource::Discovered
                    && let Ok(Some(existing)) = self.override_store.load()
                    && existing.pinned_by == PinSource::Discovered
                {
                    let _ = self.override_store.save(&persisted);
                }
                if current_meta.has_default_server != has_default
                    && let Ok(mut g) = self.gate.state.lock()
                    && let Some(active) = g.active.as_mut()
                {
                    active.resolved.meta.has_default_server = has_default;
                }
            }
            return self.current_status_with_error(None, ctx);
        }

        let new_resolved = ResolvedOperator::from_override(target, has_default);
        self.switch_operator_locked(PersistOp::Save(persisted), new_resolved, ctx)
    }

    fn handle_reset_server(&self, ctx: RequestContext) -> OperatorResponse {
        let Ok(_switch) = self.switch_lock.lock() else {
            return ctx.operator_error(
                "Dingo internal operator lock failed.",
                self.cached_server_meta(),
            );
        };
        if let Err(err) = self.ensure_initialized_under_switch_lock() {
            return ctx.operator_error(err, self.cached_server_meta());
        }

        let default_state = (self.default_provider)();
        let new_resolved = ResolvedOperator::from_default(default_state.clone());

        let (same_state, same_configured, was_custom) = {
            let Ok(g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            let Some(active) = g.active.as_ref() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            let same_state = active.resolved.state == default_state;
            let same_cfg = matches!(
                (
                    active.resolved.state.as_configured(),
                    default_state.as_configured()
                ),
                (Some(cur), Some(def)) if cur == def
            );
            (same_state, same_cfg, active.resolved.meta.is_custom_server)
        };

        if !was_custom && same_state {
            if self.override_store.clear().is_err() {
                return self
                    .current_status_with_error(Some("Failed to reset server configuration."), ctx);
            }
            return self.current_status_with_error(None, ctx);
        }

        if same_configured {
            if self.override_store.clear().is_err() {
                return self
                    .current_status_with_error(Some("Failed to reset server configuration."), ctx);
            }
            if let Ok(mut g) = self.gate.state.lock()
                && let Some(active) = g.active.as_mut()
            {
                active.resolved.meta.is_custom_server = false;
                active.resolved.meta.has_default_server = new_resolved.meta.has_default_server;
            }
            return self.current_status_with_error(None, ctx);
        }

        self.switch_operator_locked(PersistOp::Clear, new_resolved, ctx)
    }

    fn switch_operator_locked(
        &self,
        persist_op: PersistOp,
        new_resolved: ResolvedOperator,
        ctx: RequestContext,
    ) -> OperatorResponse {
        match &persist_op {
            PersistOp::Save(ov) => {
                if self.override_store.save(ov).is_err() {
                    return self.current_status_with_error(
                        Some("Failed to save server configuration."),
                        ctx,
                    );
                }
            }
            PersistOp::Clear => {
                if self.override_store.clear().is_err() {
                    return self.current_status_with_error(
                        Some("Failed to reset server configuration."),
                        ctx,
                    );
                }
            }
        }

        let mut switching_guard = {
            let Ok(mut g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            g.switching = true;
            let guard = SwitchingGuard::new(Arc::clone(&self.gate));
            while g.in_flight > 0 {
                match self.gate.condvar.wait(g) {
                    Ok(next) => g = next,
                    Err(_) => {
                        return ctx.operator_error(
                            "Dingo internal operator lock failed.",
                            ServerMeta::default(),
                        );
                    }
                }
            }
            guard
        };

        let old_active = {
            let Ok(g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            g.active.as_ref().map(|a| {
                (
                    a.generation,
                    Arc::clone(&a.service),
                    a.resolved.state.is_configured(),
                )
            })
        };

        let (old_gen, old_service_opt, old_was_configured) = match old_active {
            Some((generation, svc, cfg)) => (generation, Some(svc), cfg),
            None => (0, None, false),
        };

        if let Some(ref old_svc) = old_service_opt {
            old_svc.shutdown_realtime();
        }
        let logout_warning = if old_was_configured && let Some(ref old_svc) = old_service_opt {
            let logout = old_svc.handle_request_with_context(ClientRequest::Logout, ctx.request_id);
            logout.error.map(|message| {
                let kind = logout
                    .error_kind
                    .unwrap_or_else(|| classify_control_error(&message));
                (message, kind)
            })
        } else {
            None
        };

        // Build the replacement service AFTER retiring the old one so its authoritative session
        // epoch (scope + actual signed-in state) is always the final shared epoch.
        let new_service = self.build_service(new_resolved.state.clone(), true);
        let new_snap = Arc::new(
            new_service.handle_request_with_context(ClientRequest::Status, ctx.request_id),
        );
        let new_meta = new_resolved.meta.clone();

        let previous_slot = {
            let Ok(mut g) = self.gate.state.lock() else {
                return ctx.operator_error("Dingo internal operator lock failed.", new_meta);
            };
            let prev = g.active.replace(ActiveService {
                generation: old_gen.saturating_add(1),
                service: new_service,
                resolved: new_resolved,
            });
            g.last_snapshot = Some(Arc::clone(&new_snap));
            g.switching = false;
            switching_guard.disarm();
            self.gate.condvar.notify_all();
            prev
        };

        drop(previous_slot);
        drop(old_service_opt);

        let err_override = if new_snap.error.is_none() {
            logout_warning
                .as_ref()
                .map(|(message, kind)| (message.as_str(), *kind))
        } else {
            None
        };
        ctx.snapshot(new_snap, err_override, new_meta)
    }

    fn current_status_with_error(
        &self,
        error_override: Option<&str>,
        ctx: RequestContext,
    ) -> OperatorResponse {
        let (svc, meta) = {
            let Ok(g) = self.gate.state.lock() else {
                return ctx.operator_error(
                    "Dingo internal operator lock failed.",
                    ServerMeta::default(),
                );
            };
            match g.active.as_ref() {
                Some(active) => (Arc::clone(&active.service), active.resolved.meta.clone()),
                None => {
                    return ctx.operator_error(
                        "Dingo internal operator lock failed.",
                        ServerMeta::default(),
                    );
                }
            }
        };

        let snap = svc.handle_request_with_context(ClientRequest::Status, ctx.request_id);
        let error = error_override.map(|message| (message, classify_control_error(message)));
        ctx.snapshot(Arc::new(snap), error, meta)
    }
}

/// Attach `serverUrl`, `serverKey`, `hasDefaultServer`, and `isCustomServer` to a raw snapshot
/// JSON string, localizing `error` when needed for `locale`.
pub fn attach_server_meta(raw_json: &str, meta: &ServerMeta, locale: Locale) -> String {
    let Ok(Value::Object(mut fields)) = serde_json::from_str(raw_json) else {
        return RequestContext {
            request_id: 0,
            locale,
        }
        .operator_error("Failed to serialize Dingo snapshot.", meta.clone())
        .to_json(locale);
    };
    if let Some(Value::String(error)) = fields.get_mut("error") {
        *error = localize_error(error, locale);
    }
    // Preserve extra fields added by callers of the public JSON adapter.
    if let Ok(Value::Object(metadata)) = serde_json::to_value(meta) {
        fields.extend(metadata);
    }
    Value::Object(fields).to_string()
}

#[derive(Serialize)]
struct OperatorSnapshot<'a> {
    #[serde(flatten)]
    snapshot: &'a Snapshot,
    #[serde(flatten)]
    server: &'a ServerMeta,
}

impl OperatorResponse {
    fn to_json(&self, locale: Locale) -> String {
        match self {
            Self::Snapshot { snapshot, server } => {
                serde_json::to_string(&OperatorSnapshot { snapshot, server }).unwrap_or_else(|_| {
                    let error = localize_error("Failed to serialize Dingo snapshot.", locale);
                    let mut fallback = Snapshot::error_snapshot(false, error);
                    fallback.request_id = snapshot.request_id;
                    fallback.session_epoch = snapshot.session_epoch;
                    fallback.state = crate::types::TunnelState::Error;
                    attach_server_meta(&fallback.to_json_string(), server, locale)
                })
            }
            Self::Discovery(found) => {
                json!({"ok": true, "url": found.url, "key": found.key}).to_string()
            }
            Self::ProductInfo(info) => {
                json!({"ok": true, "version": info.version, "build": info.build}).to_string()
            }
            Self::Error {
                error,
                request_id,
                error_kind,
            } => {
                let mut reply = json!({"ok": false, "error": error});
                if *request_id != 0 {
                    reply["requestId"] = json!(request_id);
                    reply["errorKind"] = json!(error_kind);
                }
                reply.to_string()
            }
        }
    }
}

/// Convert a canonical `config.rs` validation error into a user-facing bilingual message for
/// `setServer`, `discoverServer`, and persisted override errors (without exposing env var names).
pub fn format_server_validation_error(err: &str, locale: Locale) -> String {
    let en = match err {
        "DINGO_API_URL cannot be empty." => "Server URL cannot be empty.".to_owned(),
        "DINGO_API_URL exceeds the maximum allowed length." => {
            "Server URL exceeds the maximum allowed length.".to_owned()
        }
        "DINGO_API_URL must not contain control characters." => {
            "Server URL must not contain control characters.".to_owned()
        }
        "DINGO_API_URL must not end with a trailing slash." => {
            "Server URL must not end with a trailing slash.".to_owned()
        }
        "DINGO_API_URL must not contain credentials." => {
            "Server URL must not contain credentials.".to_owned()
        }
        "DINGO_API_URL must not contain query parameters or fragments." => {
            "Server URL must not contain query parameters or fragments.".to_owned()
        }
        "DINGO_API_URL must specify a host." => "Server URL must specify a host.".to_owned(),
        "DINGO_API_URL must use HTTPS (plain HTTP is only allowed for loopback addresses)." => {
            "Server URL must use HTTPS (plain HTTP is only allowed for loopback addresses)."
                .to_owned()
        }
        "DINGO_CONFIG_KEY cannot be empty." => "Server public key cannot be empty.".to_owned(),
        "DINGO_CONFIG_KEY is not valid standard base64." => {
            "Server public key is not valid standard base64.".to_owned()
        }
        "DINGO_CONFIG_KEY must decode to exactly 32 raw bytes." => {
            "Server public key must decode to exactly 32 raw bytes.".to_owned()
        }
        "DINGO_CONFIG_KEY is not a valid Ed25519 public key." => {
            "Server public key is not a valid Ed25519 public key.".to_owned()
        }
        "DINGO_CONFIG_KEY must not be a weak Ed25519 public key." => {
            "Server public key is weak and cannot be trusted.".to_owned()
        }
        other => {
            if let Some(detail) = other.strip_prefix("DINGO_API_URL is not a valid URL: ") {
                format!("Server URL is not a valid URL: {detail}")
            } else if let Some(scheme) = other
                .strip_prefix("DINGO_API_URL scheme '")
                .and_then(|s| s.strip_suffix("' is unsupported; use https."))
            {
                format!("Server URL scheme '{scheme}' is unsupported; use https.")
            } else {
                other.to_owned()
            }
        }
    };
    localize_error(&en, locale)
}

/// Localize operator/setup errors and delegate all other messages to `crate::i18n::localize_error`.
pub fn localize_error(message: &str, locale: Locale) -> String {
    if locale != Locale::Zh {
        return message.to_owned();
    }

    match message {
        "DINGO_API_URL exceeds the maximum allowed length." => {
            "DINGO_API_URL 超过允许的最大长度。".to_owned()
        }
        "DINGO_API_URL must not contain control characters." => {
            "DINGO_API_URL 不能包含控制字符。".to_owned()
        }
        "DINGO_CONFIG_KEY cannot be empty." => "DINGO_CONFIG_KEY 不能为空。".to_owned(),
        "DINGO_CONFIG_KEY must not be a weak Ed25519 public key." => {
            "DINGO_CONFIG_KEY 不能是弱 Ed25519 公钥。".to_owned()
        }
        "Configured Ed25519 public key is weak and cannot be trusted." => {
            "配置的 Ed25519 公钥为弱密钥，无法信任。".to_owned()
        }

        "Server URL cannot be empty." => "服务器地址不能为空。".to_owned(),
        "Server URL exceeds the maximum allowed length." => {
            "服务器地址超过允许的最大长度。".to_owned()
        }
        "Server URL must not contain control characters." => {
            "服务器地址不能包含控制字符。".to_owned()
        }
        "Server URL must not end with a trailing slash." => {
            "服务器地址不能以斜杠结尾。".to_owned()
        }
        "Server URL must not contain credentials." => "服务器地址不能包含凭据信息。".to_owned(),
        "Server URL must not contain query parameters or fragments." => {
            "服务器地址不能包含查询参数或片段。".to_owned()
        }
        "Server URL must specify a host." => "服务器地址必须指定主机名。".to_owned(),
        "Server URL must use HTTPS (plain HTTP is only allowed for loopback addresses)." => {
            "服务器地址必须使用 HTTPS（仅回环地址允许使用 HTTP）。".to_owned()
        }
        "Server public key cannot be empty." => "服务器公钥不能为空。".to_owned(),
        "Server public key is not valid standard base64." => {
            "服务器公钥不是有效的标准 Base64 编码。".to_owned()
        }
        "Server public key must decode to exactly 32 raw bytes." => {
            "服务器公钥解码后必须为 32 字节。".to_owned()
        }
        "Server public key is not a valid Ed25519 public key." => {
            "服务器公钥不是有效的 Ed25519 公钥。".to_owned()
        }
        "Server public key is weak and cannot be trusted." => {
            "服务器公钥为弱密钥，无法信任。".to_owned()
        }

        "Server URL must be a string." => "服务器地址必须为字符串。".to_owned(),
        "Server URL and public key must be strings." => "服务器地址和公钥必须为字符串。".to_owned(),
        "Service discovery endpoint returned an unexpected redirect." => {
            "服务发现接口返回了意外的重定向。".to_owned()
        }
        "QR code scanning is only supported on iOS." => "仅 iOS 支持二维码扫描。".to_owned(),
        "Failed to read saved server configuration." => "读取已保存的服务器配置失败。".to_owned(),
        "Saved server configuration uses an unsupported version." => {
            "已保存的服务器配置版本不受支持。".to_owned()
        }
        "Failed to save server configuration." => "保存服务器配置失败。".to_owned(),
        "Failed to reset server configuration." => "重置服务器配置失败。".to_owned(),
        "Server configuration changed while the request was in progress; please retry." => {
            "请求执行期间服务器配置已更改，请重试。".to_owned()
        }
        "Server configuration switch is currently in progress; please retry." => {
            "正在切换服务器配置，请稍后重试。".to_owned()
        }
        "Dingo internal operator lock failed." => "Dingo 内部服务配置锁异常。".to_owned(),
        other => {
            if let Some(detail) = other.strip_prefix("Saved server configuration is invalid: ") {
                format!("已保存的服务器配置无效：{}", localize_error(detail, Locale::Zh))
            } else if let Some(detail) = other.strip_prefix("Server URL is not a valid URL: ") {
                format!("服务器地址不是有效的 URL：{detail}")
            } else if let Some(scheme) = other
                .strip_prefix("Server URL scheme '")
                .and_then(|s| s.strip_suffix("' is unsupported; use https."))
            {
                format!("服务器地址不支持协议 '{scheme}'，请使用 https。")
            } else {
                i18n::localize_error(other, Locale::Zh)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utility_requests_preserve_legacy_replies_and_never_open_account_storage() {
        struct Discovery;
        impl ServiceDiscovery for Discovery {
            fn discover_service(&self, url: &str) -> Result<DiscoveredService, ApiError> {
                if url.is_empty() {
                    return Err(ApiError::Protocol("DINGO_API_URL cannot be empty.".into()));
                }
                Ok(DiscoveredService {
                    url: url.into(),
                    key: "key".into(),
                })
            }
        }

        let store = Arc::new(crate::storage::MemoryOperatorOverrideStore::new(None));
        let manager = OperatorManager::new_with_extras(
            store.clone(),
            Arc::new(|| panic!("utility requests must not resolve the operator")),
            Arc::new(|_| panic!("utility requests must not initialize a service")),
            Arc::new(Discovery),
            Arc::new(|| ProductInfo {
                version: "1.2.3".into(),
                build: "42".into(),
            }),
            None,
        );
        let ctx = RequestContext {
            request_id: 9,
            locale: Locale::Zh,
        };
        let discover = |url: &str| {
            manager.handle_request(OperatorRequest::DiscoverServer { url: url.into() }, ctx)
        };
        assert!(
            matches!(discover("https://example.test"), OperatorResponse::Discovery(found)
            if found.url == "https://example.test" && found.key == "key")
        );
        assert!(matches!(discover(""), OperatorResponse::Error {
            request_id: 9, error_kind: ControlErrorKind::InvalidRequest, error
        } if error == "服务器地址不能为空。"));
        let legacy =
            |raw| serde_json::from_str::<Value>(&manager.handle_request_json(raw)).unwrap();
        assert_eq!(
            legacy(r#"{"action":"discoverServer","url":"","locale":"zh"}"#),
            json!({"ok": false, "error": "服务器地址不能为空。"})
        );
        assert_eq!(
            legacy(r#"{"action":"productInfo"}"#),
            json!({"ok": true, "version": "1.2.3", "build": "42"})
        );
        assert_eq!(
            legacy(r#"{"action":"scanSetupLink","requestId":10}"#)["requestId"],
            10
        );
        assert!(store.snapshot().is_none());
    }

    #[test]
    fn shared_snapshot_localizes_per_reader_without_changing_cached_data() {
        let mut snapshot = Snapshot::error_snapshot(true, "Server URL cannot be empty.");
        snapshot.request_id = 13;
        snapshot.session_epoch = 42;
        snapshot.error_kind = Some(ControlErrorKind::Network);
        snapshot.hours.push(crate::types::Hour {
            at: 3_600_000,
            uploaded: 17,
            downloaded: 43,
        });
        let server = ServerMeta {
            server_url: "https://example.test".into(),
            is_custom_server: true,
            ..ServerMeta::default()
        };
        let snapshot = Arc::new(snapshot);
        let read = |request_id, locale, error| {
            let response = RequestContext { locale, request_id }.snapshot(
                Arc::clone(&snapshot),
                error,
                server.clone(),
            );
            serde_json::from_str::<Value>(&response.to_json(locale)).unwrap()
        };
        let zh = read(14, Locale::Zh, None);
        assert_eq!(zh["requestId"], 14);
        assert_eq!(zh["sessionEpoch"], 42);
        assert_eq!(zh["errorKind"], "network");
        assert_eq!(zh["error"], "服务器地址不能为空。");
        assert_eq!(zh["hours"][0]["downloaded"], 43);
        assert_eq!(zh["serverUrl"], server.server_url);
        assert_eq!(zh["isCustomServer"], true);
        let retry = read(
            15,
            Locale::En,
            Some(("retry", ControlErrorKind::StaleSession)),
        );
        assert_eq!(retry["error"], "retry");
        assert_eq!(retry["requestId"], 15);
        assert_eq!(retry["errorKind"], "staleSession");
        let english = read(13, Locale::En, None);
        assert_eq!(english["error"], "Server URL cannot be empty.");
        assert_eq!(
            serde_json::from_value::<Snapshot>(english).unwrap(),
            *snapshot
        );
    }
}
