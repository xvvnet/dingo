//! Operator setup lifecycle, atomic server override resolution, unauthenticated service discovery,
//! QR setup link scanning, product info reporting, safe service switching, stale-request
//! suppression, and top-level `Dingo.request` metadata attachment.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};

use serde::Deserialize;
use serde_json::{Map, Value, json};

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
    PinSource, SecretStore, StorageScope, default_secret_store, resolve_bundle_id,
};
use crate::types::{ClientRequest, Snapshot};

/// Top-level server metadata fields attached to every JSON object returned by `Dingo.request`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    last_snapshot: Option<Value>,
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
/// provides pre-trust `discoverServer`, native `scanSetupLink`, and `productInfo` actions,
/// ensures retired services are logged out synchronously and dropped without lingering strong
/// references, and suppresses stale in-flight request responses across switches.
pub struct OperatorManager {
    override_store: Arc<dyn OperatorOverrideStore>,
    default_provider: Arc<DefaultProvider>,
    service_builder: Arc<ServiceBuilder>,
    discovery: Arc<dyn ServiceDiscovery>,
    product_info_provider: Arc<ProductInfoProvider>,
    coordination: Option<SharedCoordinationStore>,
    switch_lock: Mutex<()>,
    gate: Arc<SharedGate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionEnvelope {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    url: Option<Value>,
    #[serde(default)]
    public_key: Option<Value>,
    #[serde(default)]
    source: Option<Value>,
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
        let coordination = cfg!(target_os = "ios")
            .then(|| SharedCoordinationStore::new(&data_dir));
        let coord_for_builder = coordination.clone();
        let service_builder: Arc<ServiceBuilder> = Arc::new(move |operator| {
            let scope = StorageScope::new(bundle_id.clone(), &operator);
            let state_store = Arc::new(FileStateStore::new_scoped(data_dir.clone(), &scope));
            let secret_store: Arc<dyn SecretStore> =
                Arc::from(default_secret_store(data_dir.clone(), scope));
            let api = Arc::new(UreqApiClient::new());
            let host: Arc<dyn HostBridge> = Arc::from(default_host_bridge());
            let clock = Arc::new(SystemClock);
            Arc::new(DingoService::new_with_options(
                operator,
                api,
                host,
                state_store,
                secret_store,
                clock,
                ServicePlatformPolicy::for_current_target(),
                coord_for_builder.clone(),
            ))
        });
        Self::new_with_extras(
            override_store,
            default_provider,
            service_builder,
            Arc::new(UreqApiClient::new()),
            Arc::new(crate::product_info),
            coordination,
        )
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

    /// Dispatch a raw JSON `Dingo.request` payload:
    /// - Utility actions (`discoverServer`, `scanSetupLink`, `productInfo`) return
    ///   `{"ok":true,...}` or `{"ok":false,"error":"..."}` without touching account credentials.
    /// - Control actions (`status`, `login`, `connect`, `disconnect`, `sync`, `logout`,
    ///   `reporting`, `diagnostics`, `setServer`, `resetServer`) return a JSON `Snapshot` enriched
    ///   with `serverUrl`, `serverKey`, `hasDefaultServer`, and `isCustomServer`.
    pub fn handle_request_json(&self, raw: &str) -> String {
        let locale = Locale::from_request_json(raw);
        let envelope = serde_json::from_str::<ActionEnvelope>(raw).ok();
        match envelope.as_ref().and_then(|e| e.action.as_deref()) {
            Some("discoverServer") => {
                let env = envelope.expect("matched Some");
                self.handle_discover_server(env.url, locale)
            }
            Some("scanSetupLink") => self.handle_scan_setup_link(locale),
            Some("productInfo") => self.handle_product_info(),
            Some("setServer") => {
                let env = envelope.expect("matched Some");
                self.handle_set_server(env.url, env.public_key, env.source, locale)
            }
            Some("resetServer") => self.handle_reset_server(locale),
            action => {
                let is_status = action == Some("status");
                self.handle_service_request(raw, is_status, locale)
            }
        }
    }

    fn handle_discover_server(&self, url_val: Option<Value>, locale: Locale) -> String {
        let raw_url = match url_val {
            Some(Value::String(u)) => u,
            _ => {
                return utility_error_json("Server URL must be a string.", locale);
            }
        };

        // Pure read-only unauthenticated HTTPS GET /v1/service — NEVER saves or overwrites pins,
        // NEVER sends credentials or tokens before user trust confirmation.
        match self.discovery.discover_service(&raw_url) {
            Ok(found) => json!({
                "ok": true,
                "url": found.url,
                "key": found.key,
            })
            .to_string(),
            Err(ApiError::Protocol(reason)) => {
                let formatted = format_server_validation_error(&reason, locale);
                json!({
                    "ok": false,
                    "error": formatted,
                })
                .to_string()
            }
            Err(err) => utility_error_json(&err.user_message(), locale),
        }
    }

    fn handle_scan_setup_link(&self, locale: Locale) -> String {
        if let Err(err) = self.ensure_initialized() {
            return utility_error_json(err, locale);
        }
        let svc = match self.gate.state.lock() {
            Ok(g) => g.active.as_ref().map(|a| Arc::clone(&a.service)),
            Err(_) => None,
        };
        let Some(svc) = svc else {
            return utility_error_json("Dingo internal operator lock failed.", locale);
        };
        match svc.scan_setup_link() {
            Ok(link) => json!({
                "ok": true,
                "link": link,
            })
            .to_string(),
            Err(err) => utility_error_json(&err, locale),
        }
    }

    fn handle_product_info(&self) -> String {
        let info = (self.product_info_provider)();
        json!({
            "ok": true,
            "version": info.version,
            "build": info.build,
        })
        .to_string()
    }

    fn build_service(&self, state: OperatorConfigState) -> Arc<DingoService> {
        let svc = (self.service_builder)(state);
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
        let svc = self.build_service(resolved.state.clone());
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

    fn handle_service_request(&self, raw: &str, is_status: bool, locale: Locale) -> String {
        if let Err(err) = self.ensure_initialized() {
            return error_response_json(false, err, &self.cached_server_meta(), locale);
        }

        let (generation, mut guard, svc, meta) = {
            let Ok(mut g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            let Some(active) = g.active.as_ref() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            if g.switching {
                let meta = active.resolved.meta.clone();
                let configured = active.resolved.state.is_configured();
                let base = g
                    .last_snapshot
                    .clone()
                    .unwrap_or_else(|| snapshot_to_value(&Snapshot::disconnected(configured)));
                let err_override = if is_status {
                    None
                } else {
                    Some("Server configuration switch is currently in progress; please retry.")
                };
                return finalize_value(base, err_override, &meta, locale);
            }
            let generation = active.generation;
            let svc = Arc::clone(&active.service);
            let meta = active.resolved.meta.clone();
            g.in_flight += 1;
            let guard = InFlightGuard::new(Arc::clone(&self.gate));
            (generation, guard, svc, meta)
        };

        let raw_json = svc.handle_request_json(raw);
        drop(svc);

        let parsed = serde_json::from_str::<Value>(&raw_json).ok();
        let Ok(mut g) = self.gate.state.lock() else {
            guard.disarm();
            return error_response_json(
                false,
                "Dingo internal operator lock failed.",
                &meta,
                locale,
            );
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
                        return error_response_json(
                            false,
                            "Dingo internal operator lock failed.",
                            &ServerMeta::default(),
                            locale,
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
                .unwrap_or_else(|| snapshot_to_value(&Snapshot::disconnected(new_configured)));
            let err_override = if is_status {
                None
            } else {
                Some("Server configuration changed while the request was in progress; please retry.")
            };
            return finalize_value(base, err_override, &new_meta, locale);
        }

        let latest_meta = g
            .active
            .as_ref()
            .map(|a| a.resolved.meta.clone())
            .unwrap_or(meta);
        if let Some(ref val) = parsed
            && val.is_object()
        {
            g.last_snapshot = Some(val.clone());
        }
        drop(g);

        match parsed {
            Some(val) if val.is_object() => finalize_value(val, None, &latest_meta, locale),
            _ => attach_server_meta(&raw_json, &latest_meta, locale),
        }
    }

    fn handle_set_server(
        &self,
        url_val: Option<Value>,
        key_val: Option<Value>,
        source_val: Option<Value>,
        locale: Locale,
    ) -> String {
        let Ok(_switch) = self.switch_lock.lock() else {
            return error_response_json(
                false,
                "Dingo internal operator lock failed.",
                &self.cached_server_meta(),
                locale,
            );
        };
        if let Err(err) = self.ensure_initialized_under_switch_lock() {
            return error_response_json(false, err, &self.cached_server_meta(), locale);
        }

        let (raw_url, raw_key) = match (url_val, key_val) {
            (Some(Value::String(u)), Some(Value::String(k))) => (u, k),
            _ => {
                return self.current_status_with_error(
                    Some("Server URL and public key must be strings."),
                    locale,
                );
            }
        };

        let pin_source = PinSource::parse_optional(source_val.as_ref().and_then(Value::as_str));

        let target = match parse_operator_pair(&raw_url, &raw_key) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let msg = format_server_validation_error(&reason, locale);
                return self.current_status_with_error(Some(&msg), locale);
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
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            let Some(active) = g.active.as_ref() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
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
                        locale,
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
            return self.current_status_with_error(None, locale);
        }

        let new_resolved = ResolvedOperator::from_override(target, has_default);
        self.switch_operator_locked(PersistOp::Save(persisted), new_resolved, locale)
    }

    fn handle_reset_server(&self, locale: Locale) -> String {
        let Ok(_switch) = self.switch_lock.lock() else {
            return error_response_json(
                false,
                "Dingo internal operator lock failed.",
                &self.cached_server_meta(),
                locale,
            );
        };
        if let Err(err) = self.ensure_initialized_under_switch_lock() {
            return error_response_json(false, err, &self.cached_server_meta(), locale);
        }

        let default_state = (self.default_provider)();
        let new_resolved = ResolvedOperator::from_default(default_state.clone());

        let (same_state, same_configured, was_custom) = {
            let Ok(g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            let Some(active) = g.active.as_ref() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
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
                return self.current_status_with_error(
                    Some("Failed to reset server configuration."),
                    locale,
                );
            }
            return self.current_status_with_error(None, locale);
        }

        if same_configured {
            if self.override_store.clear().is_err() {
                return self.current_status_with_error(
                    Some("Failed to reset server configuration."),
                    locale,
                );
            }
            if let Ok(mut g) = self.gate.state.lock()
                && let Some(active) = g.active.as_mut()
            {
                active.resolved.meta.is_custom_server = false;
                active.resolved.meta.has_default_server = new_resolved.meta.has_default_server;
            }
            return self.current_status_with_error(None, locale);
        }

        self.switch_operator_locked(PersistOp::Clear, new_resolved, locale)
    }

    fn switch_operator_locked(
        &self,
        persist_op: PersistOp,
        new_resolved: ResolvedOperator,
        locale: Locale,
    ) -> String {
        match &persist_op {
            PersistOp::Save(ov) => {
                if self.override_store.save(ov).is_err() {
                    return self.current_status_with_error(
                        Some("Failed to save server configuration."),
                        locale,
                    );
                }
            }
            PersistOp::Clear => {
                if self.override_store.clear().is_err() {
                    return self.current_status_with_error(
                        Some("Failed to reset server configuration."),
                        locale,
                    );
                }
            }
        }

        let mut switching_guard = {
            let Ok(mut g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            g.switching = true;
            let guard = SwitchingGuard::new(Arc::clone(&self.gate));
            while g.in_flight > 0 {
                match self.gate.condvar.wait(g) {
                    Ok(next) => g = next,
                    Err(_) => {
                        return error_response_json(
                            false,
                            "Dingo internal operator lock failed.",
                            &ServerMeta::default(),
                            locale,
                        );
                    }
                }
            }
            guard
        };

        let old_active = {
            let Ok(g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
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

        // Publish cross-process session epoch change immediately so an active iOS Tunnel Extension
        // observes the server switch even if the prior service was unconfigured or NE IPC races.
        if let Some(coord) = self.coordination.as_ref() {
            let next_fp = new_resolved
                .state
                .as_configured()
                .map(OperatorConfig::scope_fingerprint)
                .unwrap_or_else(|| "unconfigured".to_owned());
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let _ = coord.publish_session_epoch(&next_fp, None, false, false, now_ms);
        }

        let logout_warning = if old_was_configured
            && let Some(ref old_svc) = old_service_opt
        {
            old_svc.handle_request(ClientRequest::Logout).error
        } else {
            None
        };

        let new_service = self.build_service(new_resolved.state.clone());
        let new_snap = new_service.handle_request(ClientRequest::Status);
        let new_snap_value = snapshot_to_value(&new_snap);
        let new_meta = new_resolved.meta.clone();

        let previous_slot = {
            let Ok(mut g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &new_meta,
                    locale,
                );
            };
            let prev = g.active.replace(ActiveService {
                generation: old_gen.saturating_add(1),
                service: new_service,
                resolved: new_resolved,
            });
            g.last_snapshot = Some(new_snap_value.clone());
            g.switching = false;
            switching_guard.disarm();
            self.gate.condvar.notify_all();
            prev
        };

        drop(previous_slot);
        drop(old_service_opt);

        let err_override = if new_snap.error.is_none() {
            logout_warning.as_deref()
        } else {
            None
        };
        finalize_value(new_snap_value, err_override, &new_meta, locale)
    }

    fn current_status_with_error(&self, error_override: Option<&str>, locale: Locale) -> String {
        let (svc, meta) = {
            let Ok(g) = self.gate.state.lock() else {
                return error_response_json(
                    false,
                    "Dingo internal operator lock failed.",
                    &ServerMeta::default(),
                    locale,
                );
            };
            match g.active.as_ref() {
                Some(active) => (Arc::clone(&active.service), active.resolved.meta.clone()),
                None => {
                    return error_response_json(
                        false,
                        "Dingo internal operator lock failed.",
                        &ServerMeta::default(),
                        locale,
                    );
                }
            }
        };

        let snap = svc.handle_request(ClientRequest::Status);
        finalize_value(snapshot_to_value(&snap), error_override, &meta, locale)
    }
}

fn utility_error_json(message: &str, locale: Locale) -> String {
    json!({
        "ok": false,
        "error": localize_error(message, locale),
    })
    .to_string()
}

/// Attach `serverUrl`, `serverKey`, `hasDefaultServer`, and `isCustomServer` to a raw snapshot
/// JSON string, localizing `error` when needed for `locale`.
pub fn attach_server_meta(raw_json: &str, meta: &ServerMeta, locale: Locale) -> String {
    match serde_json::from_str::<Value>(raw_json) {
        Ok(val) if val.is_object() => finalize_value(val, None, meta, locale),
        _ => error_response_json(false, "Failed to serialize Dingo snapshot.", meta, locale),
    }
}

fn snapshot_to_value(snap: &Snapshot) -> Value {
    serde_json::to_value(snap).unwrap_or_else(|_| Value::Object(Map::new()))
}

fn error_response_json(
    configured: bool,
    message: &str,
    meta: &ServerMeta,
    locale: Locale,
) -> String {
    let snap = Snapshot::error_snapshot(configured, message);
    finalize_value(snapshot_to_value(&snap), None, meta, locale)
}

fn finalize_value(
    mut value: Value,
    error_override: Option<&str>,
    meta: &ServerMeta,
    locale: Locale,
) -> String {
    if let Some(map) = value.as_object_mut() {
        if let Some(err) = error_override {
            map.insert(
                "error".to_owned(),
                Value::String(localize_error(err, locale)),
            );
        } else if let Some(Value::String(existing)) = map.get("error") {
            let localized = localize_error(existing, locale);
            map.insert("error".to_owned(), Value::String(localized));
        }
        map.insert(
            "serverUrl".to_owned(),
            Value::String(meta.server_url.clone()),
        );
        map.insert(
            "serverKey".to_owned(),
            Value::String(meta.server_key.clone()),
        );
        map.insert(
            "hasDefaultServer".to_owned(),
            Value::Bool(meta.has_default_server),
        );
        map.insert(
            "isCustomServer".to_owned(),
            Value::Bool(meta.is_custom_server),
        );
        if let Ok(serialized) = serde_json::to_string(&value) {
            return serialized;
        }
    }

    let fallback_err = localize_error("Failed to serialize Dingo snapshot.", locale);
    let mut fallback = Map::new();
    fallback.insert("configured".to_owned(), Value::Bool(false));
    fallback.insert("account".to_owned(), Value::Null);
    fallback.insert("state".to_owned(), Value::String("error".to_owned()));
    fallback.insert("uploaded".to_owned(), Value::from(0u64));
    fallback.insert("downloaded".to_owned(), Value::from(0u64));
    fallback.insert("connectedAt".to_owned(), Value::Null);
    fallback.insert("revision".to_owned(), Value::from(0u64));
    fallback.insert("reporting".to_owned(), Value::Bool(false));
    fallback.insert("diagnostics".to_owned(), Value::Bool(false));
    fallback.insert("error".to_owned(), Value::String(fallback_err));
    fallback.insert("activeTcp".to_owned(), Value::from(0u64));
    fallback.insert("hours".to_owned(), Value::Array(Vec::new()));
    fallback.insert("flows".to_owned(), Value::Array(Vec::new()));
    fallback.insert("partial".to_owned(), Value::Bool(false));
    fallback.insert(
        "serverUrl".to_owned(),
        Value::String(meta.server_url.clone()),
    );
    fallback.insert(
        "serverKey".to_owned(),
        Value::String(meta.server_key.clone()),
    );
    fallback.insert(
        "hasDefaultServer".to_owned(),
        Value::Bool(meta.has_default_server),
    );
    fallback.insert(
        "isCustomServer".to_owned(),
        Value::Bool(meta.is_custom_server),
    );
    serde_json::to_string(&Value::Object(fallback)).unwrap_or_else(|_| {
        r#"{"configured":false,"account":null,"state":"error","uploaded":0,"downloaded":0,"connectedAt":null,"revision":0,"reporting":false,"diagnostics":false,"error":"Failed to serialize Dingo snapshot.","activeTcp":0,"hours":[],"flows":[],"partial":false,"serverUrl":"","serverKey":"","hasDefaultServer":false,"isCustomServer":false}"#.to_owned()
    })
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
