//! Authenticated WebSocket realtime client (`GET /v1/events`) for `DingoService` and
//! `dingo-tunnel-control`.
//!
//! Responsibilities:
//! - Connects over `wss://` (with strict OS TLS validation via `rustls-platform-verifier`) or
//!   loopback `ws://`, authenticating exclusively via `Authorization: Bearer <device-token>`.
//! - Holds only `Weak<DingoService>` so retired services are never kept alive; wakes and exits
//!   immediately on `DingoService::drop`.
//! - Tracks monotonic auth session generations AND cross-process `ws_yielded` ownership so logout,
//!   revocation, account switch, or iOS Extension takeover aborts any in-flight socket immediately
//!   without stale sends, cross-account leakage, or App/Extension WebSocket competition.
//! - Applies server-pushed `config.updated` via the exact HTTPS signed verification/reload path
//!   and reports truthful `config.applied` / `config.failed` results (omitting sensitive errors).
//! - Applies server-pushed `session.revoked` (and HTTP 401 upgrade rejections) immediately.
//! - Sends periodic (~10s) and state/revision-change `heartbeat` messages and bounded (~2s,
//!   <=128 active rows, <=192 KiB) `connections` snapshots only while `watch` is enabled.
//! - Handles ping/pong keepalive, bounded exponential backoff with jitter, and silent fallback
//!   against prior 1.2 servers that lack `/v1/events`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, StatusCode};
use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use url::{Host, Url};

use crate::probe::{ProbeRequest, ProbeRow, sanitize_probe_rows};
use crate::runtime_log::{LogEntry, LogEvent};
use crate::service::DingoService;
use crate::types::{ConfigFailure, DeviceInfo, FlowRow, TunnelState};

/// Maximum active flow rows included in one `connections` WebSocket message.
pub const MAX_LIVE_CONNECTIONS_ROWS: usize = crate::types::MAX_STATUS_FLOW_ROWS;
/// Maximum serialized JSON byte size for one `connections` WebSocket message (192 KiB).
pub const MAX_LIVE_CONNECTIONS_BYTES: usize = crate::types::MAX_STATUS_FLOW_BYTES;
/// Maximum accepted incoming WebSocket control message/frame size (64 KiB).
pub const MAX_INCOMING_WS_MESSAGE_BYTES: usize = 64 * 1024;

/// Default periodic heartbeat cadence (~10s).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// Default watched live active connections cadence (~2s).
pub const DEFAULT_WATCH_INTERVAL: Duration = Duration::from_secs(2);
/// Default WebSocket Ping keepalive cadence.
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(25);
/// Default WebSocket Pong liveness timeout.
pub const DEFAULT_PONG_TIMEOUT: Duration = Duration::from_secs(15);
/// Default TCP + TLS + WS upgrade connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Initial reconnect backoff after failure.
pub const DEFAULT_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Maximum reconnect backoff cap.
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Backoff used when talking to a prior 1.2 server without `/v1/events` (404/405/501).
pub const DEFAULT_LEGACY_BACKOFF: Duration = Duration::from_secs(60);
/// Minimum connection duration before resetting exponential reconnect backoff.
pub const DEFAULT_STABLE_RESET_DURATION: Duration = Duration::from_secs(5);

/// Runtime tuning for the realtime WebSocket worker. Production uses `RealtimeConfig::default()`.
#[derive(Clone)]
pub struct RealtimeConfig {
    pub heartbeat_interval: Duration,
    pub watch_interval: Duration,
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
    pub connect_timeout: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    pub legacy_backoff: Duration,
    pub stable_reset_duration: Duration,
    /// Optional TLS configuration override for automated local `wss://` tests.
    /// Production always leaves this `None` and uses `rustls-platform-verifier`.
    pub tls_config_override: Option<Arc<ClientConfig>>,
    /// Optional `deviceInfo` override for automated tests.
    /// Production always leaves this `None` and uses the lazily cached runtime `DeviceInfo`.
    pub device_info_override: Option<Option<DeviceInfo>>,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            watch_interval: DEFAULT_WATCH_INTERVAL,
            ping_interval: DEFAULT_PING_INTERVAL,
            pong_timeout: DEFAULT_PONG_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            backoff_initial: DEFAULT_BACKOFF_INITIAL,
            backoff_max: DEFAULT_BACKOFF_MAX,
            legacy_backoff: DEFAULT_LEGACY_BACKOFF,
            stable_reset_duration: DEFAULT_STABLE_RESET_DURATION,
            tls_config_override: None,
            device_info_override: None,
        }
    }
}

impl std::fmt::Debug for RealtimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealtimeConfig")
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("watch_interval", &self.watch_interval)
            .field("ping_interval", &self.ping_interval)
            .field("pong_timeout", &self.pong_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("backoff_initial", &self.backoff_initial)
            .field("backoff_max", &self.backoff_max)
            .field("legacy_backoff", &self.legacy_backoff)
            .field("stable_reset_duration", &self.stable_reset_duration)
            .field("has_tls_override", &self.tls_config_override.is_some())
            .field(
                "has_device_info_override",
                &self.device_info_override.is_some(),
            )
            .finish()
    }
}

/// Typed server -> client control event received over `/v1/events`.
///
/// Only the contract-defined event types are accepted; no arbitrary commands exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    ConfigUpdated { revision: u64 },
    SessionRevoked,
    Watch { enabled: bool },
    /// Sent only to clients whose heartbeat declared `logs`; `debug_ms` is the remaining
    /// debug window (`0` = warnings and errors only).
    LogsConfig { debug_ms: u64 },
    Probe(ProbeRequest),
}

/// Parse one incoming JSON text message from `/v1/events`, safely ignoring unknown or malformed frames.
pub fn parse_server_event(raw: &str) -> Option<ServerEvent> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let kind = obj.get("type")?.as_str()?;
    match kind {
        "config.updated" => {
            let revision = match obj.get("revision") {
                Some(v) => v.as_u64()?,
                None => 0,
            };
            Some(ServerEvent::ConfigUpdated { revision })
        }
        "session.revoked" => Some(ServerEvent::SessionRevoked),
        "logs.config" => Some(ServerEvent::LogsConfig {
            debug_ms: obj.get("debugMs")?.as_u64()?,
        }),
        "watch" => {
            let enabled = obj.get("enabled")?.as_bool()?;
            Some(ServerEvent::Watch { enabled })
        }
        "probe" => {
            let mut fields = obj.clone();
            fields.remove("type");
            serde_json::from_value::<ProbeRequest>(fields.into())
                .ok()
                .filter(ProbeRequest::is_valid)
                .map(ServerEvent::Probe)
        }
        _ => None,
    }
}

/// Typed client -> server JSON event sent over `/v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type")]
pub enum ClientEvent {
    #[serde(rename = "heartbeat")]
    Heartbeat {
        revision: u64,
        state: TunnelState,
        uploaded: u64,
        downloaded: u64,
        #[serde(rename = "activeTcp")]
        active_tcp: u64,
        #[serde(rename = "deviceInfo", skip_serializing_if = "Option::is_none")]
        device_info: Option<DeviceInfo>,
        /// This client can upload `logs`; older servers ignore the field.
        logs: bool,
        /// Server requests this client answers. Older servers ignore the field.
        #[serde(skip_serializing_if = "<[&str]>::is_empty")]
        capabilities: &'static [&'static str],
    },
    #[serde(rename = "probe.result")]
    ProbeResult {
        id: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        results: Vec<ProbeRow>,
        /// One of [`crate::probe::PROBE_ERRORS`].
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'static str>,
    },
    #[serde(rename = "logs")]
    Logs { entries: Vec<LogEntry> },
    #[serde(rename = "connections")]
    Connections {
        flows: Vec<FlowRow>,
        partial: bool,
    },
    #[serde(rename = "config.applied")]
    ConfigApplied { revision: u64 },
    #[serde(rename = "config.failed")]
    ConfigFailed {
        revision: u64,
        #[serde(flatten)]
        failure: ConfigFailure,
    },
}

/// Advertised in heartbeats by clients that answer `probe` requests.
pub const PROBE_CAPABILITIES: &[&str] = &["probe"];

impl ClientEvent {
    pub fn probe_result(id: String, outcome: Result<Vec<ProbeRow>, &'static str>) -> Self {
        let (results, error) = match outcome {
            Ok(rows) => (sanitize_probe_rows(rows), None),
            Err(error) => (Vec::new(), Some(error)),
        };
        Self::ProbeResult { id, results, error }
    }
}

/// Build a strictly bounded `connections` snapshot (`<= 128` sanitized active rows and
/// `<= 192 KiB` serialized JSON) and return both the typed event and compact JSON payload.
pub fn build_connections_event(
    active_flows: Vec<FlowRow>,
    base_partial: bool,
) -> (ClientEvent, String) {
    const ENVELOPE_BYTES: usize = 50;

    let mut partial = base_partial;
    let mut rows: Vec<FlowRow> =
        Vec::with_capacity(active_flows.len().min(MAX_LIVE_CONNECTIONS_ROWS));
    let mut used_bytes = ENVELOPE_BYTES;

    for raw in active_flows {
        let Some(clean) = raw.sanitize() else {
            continue;
        };
        if !clean.is_active() {
            continue;
        }
        if rows.len() >= MAX_LIVE_CONNECTIONS_ROWS {
            partial = true;
            break;
        }
        let Ok(row_bytes) = serde_json::to_vec(&clean).map(|v| v.len()) else {
            continue;
        };
        let added = row_bytes + usize::from(!rows.is_empty());
        if used_bytes + added > MAX_LIVE_CONNECTIONS_BYTES {
            partial = true;
            break;
        }
        used_bytes += added;
        rows.push(clean);
    }

    loop {
        let event = ClientEvent::Connections {
            flows: rows.clone(),
            partial,
        };
        if let Ok(json) = serde_json::to_string(&event)
            && json.len() <= MAX_LIVE_CONNECTIONS_BYTES
        {
            return (event, json);
        }
        if rows.pop().is_none() {
            let empty = ClientEvent::Connections {
                flows: Vec::new(),
                partial: true,
            };
            let json = serde_json::to_string(&empty).unwrap_or_else(|_| {
                r#"{"type":"connections","flows":[],"partial":true}"#.to_owned()
            });
            return (empty, json);
        }
        partial = true;
    }
}

/// Derive and validate the `/v1/events` WebSocket URL from a normalized HTTP/HTTPS API base URL.
///
/// Enforces `wss://` for all non-loopback hosts, permits `ws://` only for loopback hosts
/// (`localhost`, `127.0.0.0/8`, `::1`), and rejects credentials, query strings, or fragments.
pub fn build_events_ws_url(api_url: &str) -> Result<Url, String> {
    let trimmed = api_url.trim();
    if trimmed.is_empty() {
        return Err("Server URL cannot be empty.".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid server URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Server URL must not contain credentials.".to_owned());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Server URL must not contain query parameters or fragments.".to_owned());
    }
    let host = parsed
        .host()
        .ok_or_else(|| "Server URL must specify a host.".to_owned())?;

    let ws_scheme = match parsed.scheme() {
        "https" => "wss",
        "http" => {
            if is_loopback_host(&host) {
                "ws"
            } else {
                return Err(
                    "Plaintext ws:// is only allowed for loopback addresses; use https/wss."
                        .to_owned(),
                );
            }
        }
        other => {
            return Err(format!("Unsupported server URL scheme '{other}'."));
        }
    };

    let mut ws_url = parsed.clone();
    ws_url
        .set_scheme(ws_scheme)
        .map_err(|()| "Failed to set WebSocket URL scheme.".to_owned())?;
    let base_path = ws_url.path().trim_end_matches('/');
    let events_path = if base_path.is_empty() {
        "/v1/events".to_owned()
    } else {
        format!("{base_path}/v1/events")
    };
    ws_url.set_path(&events_path);
    ws_url.set_query(None);
    ws_url.set_fragment(None);
    Ok(ws_url)
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
    }
}

/// Build the production rustls `ClientConfig` using the OS platform certificate verifier
/// (`rustls-platform-verifier`) and `aws-lc-rs`, matching `UreqApiClient`.
pub fn build_platform_tls_config() -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
        .with_platform_verifier()
        .map_err(|e| format!("Platform TLS verifier initialization failed: {e}"))?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Result of handling a pushed `config.updated` event or reconnect reconciliation inside `DingoService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigSyncOutcome {
    Applied {
        revision: u64,
        emit_applied: bool,
    },
    Failed {
        revision: u64,
        failure: ConfigFailure,
    },
    PendingApply,
    Unchanged,
    Revoked,
    StaleSession,
}

/// Snapshot of credentials needed to open one authenticated WebSocket connection.
pub(crate) struct RealtimeCredentials {
    pub api_url: String,
    pub token: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SignalState {
    auth_generation: u64,
    state_seq: u64,
    session_active: bool,
    ws_yielded: bool,
    shutdown: bool,
}

/// Lock-free / watch-based coordination bridge between `DingoService` and its background
/// WebSocket worker. Holds zero references back to `DingoService` (no `Arc` cycle).
pub(crate) struct RealtimeControl {
    auth_generation: AtomicU64,
    session_active: AtomicBool,
    ws_yielded: AtomicBool,
    shutdown: AtomicBool,
    tx: watch::Sender<SignalState>,
}

impl RealtimeControl {
    pub(crate) fn new(initial_generation: u64, session_active: bool) -> Self {
        let initial = SignalState {
            auth_generation: initial_generation,
            state_seq: 0,
            session_active,
            ws_yielded: false,
            shutdown: false,
        };
        let (tx, _rx) = watch::channel(initial);
        Self {
            auth_generation: AtomicU64::new(initial_generation),
            session_active: AtomicBool::new(session_active),
            ws_yielded: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            tx,
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    pub(crate) fn is_ws_yielded(&self) -> bool {
        self.ws_yielded.load(Ordering::Acquire)
    }

    /// Yield or reclaim `/v1/events` WebSocket ownership (used on iOS App so App and Extension
    /// never compete for WebSockets). Yielding immediately wakes and closes any active App socket.
    pub(crate) fn set_ws_yielded(&self, yielded: bool) {
        let prev = self.ws_yielded.swap(yielded, Ordering::AcqRel);
        if prev != yielded {
            self.tx.send_modify(|s| {
                s.ws_yielded = yielded;
            });
        }
    }

    pub(crate) fn is_session_active(&self) -> bool {
        !self.shutdown.load(Ordering::Acquire)
            && self.session_active.load(Ordering::Acquire)
            && !self.ws_yielded.load(Ordering::Acquire)
    }

    /// Fast atomic check guarding every WebSocket send and upgrade against stale or yielded sessions.
    pub(crate) fn is_session_current(&self, expected_gen: u64) -> bool {
        !self.shutdown.load(Ordering::Acquire)
            && self.session_active.load(Ordering::Acquire)
            && !self.ws_yielded.load(Ordering::Acquire)
            && self.auth_generation.load(Ordering::Acquire) == expected_gen
    }

    pub(crate) fn begin_auth_transition(&self) -> u64 {
        self.session_active.store(false, Ordering::Release);
        let next_gen = self.auth_generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.tx.send_modify(|s| {
            s.auth_generation = next_gen;
            s.session_active = false;
        });
        next_gen
    }

    pub(crate) fn finish_auth_transition(&self, active: bool) -> u64 {
        let effective = active && !self.shutdown.load(Ordering::Acquire);
        self.session_active.store(effective, Ordering::Release);
        let next_gen = self.auth_generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.tx.send_modify(|s| {
            s.auth_generation = next_gen;
            s.session_active = effective;
        });
        next_gen
    }

    pub(crate) fn notify_state_changed(&self) {
        if self.shutdown.load(Ordering::Acquire)
            || !self.session_active.load(Ordering::Acquire)
            || self.ws_yielded.load(Ordering::Acquire)
        {
            return;
        }
        self.tx.send_modify(|s| {
            s.state_seq = s.state_seq.wrapping_add(1);
        });
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.session_active.store(false, Ordering::Release);
        let next_gen = self.auth_generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.tx.send_modify(|s| {
            s.auth_generation = next_gen;
            s.session_active = false;
            s.shutdown = true;
        });
    }

    fn subscribe(&self) -> watch::Receiver<SignalState> {
        self.tx.subscribe()
    }
}

/// Spawn the background realtime WebSocket worker thread holding only `Weak<DingoService>`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn spawn_worker(
    weak: Weak<DingoService>,
    control: Arc<RealtimeControl>,
    config: RealtimeConfig,
) {
    let _ = std::thread::Builder::new()
        .name("dingo-realtime".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(worker_main(weak, control, config));
            rt.shutdown_timeout(Duration::from_millis(200));
        });
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn spawn_worker(
    _weak: Weak<DingoService>,
    _control: Arc<RealtimeControl>,
    _config: RealtimeConfig,
) {
}

/// Shared low-level authenticated WebSocket connection outcome reused by both `DingoService` and
/// `crates/dingo-tunnel-control` so TLS, headers, frame bounds, and status classification never drift.
pub enum WsConnectOutcome {
    Connected(Box<WebSocketStream<MaybeTlsStream<TcpStream>>>),
    Unauthorized,
    EndpointUnavailable,
    Retryable,
}

/// Open one authenticated `/v1/events` WebSocket connection enforcing `wss://` (or loopback `ws://`),
/// `Authorization: Bearer <token>`, shared `User-Agent`, and 64 KiB incoming frame caps.
pub async fn connect_events_ws_with_timeout(
    ws_url: &Url,
    token: &str,
    tls_config: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
) -> WsConnectOutcome {
    let connect_fut = async move {
        let host = match ws_url.host() {
            Some(Host::Domain(d)) => d.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return WsConnectOutcome::Retryable,
        };
        let Some(port) = ws_url.port_or_known_default() else {
            return WsConnectOutcome::Retryable;
        };

        let connector = match ws_url.scheme() {
            "wss" => {
                let Some(tls) = tls_config else {
                    return WsConnectOutcome::Retryable;
                };
                Connector::Rustls(tls)
            }
            "ws" => {
                let Some(h) = ws_url.host() else {
                    return WsConnectOutcome::Retryable;
                };
                if !is_loopback_host(&h) {
                    return WsConnectOutcome::Retryable;
                }
                Connector::Plain
            }
            _ => return WsConnectOutcome::Retryable,
        };

        let Ok(mut request) = ws_url.as_str().into_client_request() else {
            return WsConnectOutcome::Retryable;
        };
        let Ok(auth_header) = HeaderValue::from_str(&format!("Bearer {token}")) else {
            return WsConnectOutcome::Retryable;
        };
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, auth_header);
        request.headers_mut().insert(
            http::header::USER_AGENT,
            HeaderValue::from_static(crate::user_agent()),
        );

        let Ok(tcp) = TcpStream::connect((host.as_str(), port)).await else {
            return WsConnectOutcome::Retryable;
        };
        let _ = tcp.set_nodelay(true);

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(MAX_INCOMING_WS_MESSAGE_BYTES);
        ws_cfg.max_frame_size = Some(MAX_INCOMING_WS_MESSAGE_BYTES);

        match tokio_tungstenite::client_async_tls_with_config(
            request,
            tcp,
            Some(ws_cfg),
            Some(connector),
        )
        .await
        {
            Ok((ws, _resp)) => WsConnectOutcome::Connected(Box::new(ws)),
            Err(WsError::Http(resp)) => match resp.status() {
                StatusCode::UNAUTHORIZED => WsConnectOutcome::Unauthorized,
                StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::NOT_IMPLEMENTED => WsConnectOutcome::EndpointUnavailable,
                _ => WsConnectOutcome::Retryable,
            },
            Err(_) => WsConnectOutcome::Retryable,
        }
    };

    match tokio::time::timeout(connect_timeout, connect_fut).await {
        Ok(outcome) => outcome,
        Err(_) => WsConnectOutcome::Retryable,
    }
}

enum SessionExit {
    Shutdown,
    SessionChanged,
    Revoked,
    Disconnected,
}

async fn worker_main(
    weak: Weak<DingoService>,
    control: Arc<RealtimeControl>,
    cfg: RealtimeConfig,
) {
    let mut rx = control.subscribe();
    let tls_config = match cfg.tls_config_override.clone() {
        Some(custom) => Some(custom),
        None => build_platform_tls_config().ok(),
    };

    let mut backoff_attempt: u32 = 0;
    let mut last_connected_gen: Option<u64> = None;

    loop {
        if control.is_shutdown() || weak.strong_count() == 0 {
            return;
        }

        if !control.is_session_active() {
            backoff_attempt = 0;
            last_connected_gen = None;
            if wait_until_active_or_shutdown(&mut rx, &control).await {
                return;
            }
            continue;
        }

        let creds = {
            let Some(svc) = weak.upgrade() else {
                return;
            };
            svc.realtime_credentials()
        };

        let Some(creds) = creds else {
            backoff_attempt = 0;
            if wait_for_any_signal(&mut rx, &control).await {
                return;
            }
            continue;
        };

        let ws_gen = creds.generation;
        if !control.is_session_current(ws_gen) {
            continue;
        }

        let is_reconnect = last_connected_gen == Some(ws_gen);
        if last_connected_gen.is_some_and(|prev| prev != ws_gen) {
            backoff_attempt = 0;
        }

        let Ok(ws_url) = build_events_ws_url(&creds.api_url) else {
            let _ = wait_until_shutdown(&mut rx, &control).await;
            return;
        };

        let connect_res = tokio::select! {
            biased;
            _ = wait_for_session_abort(&mut rx, &control, ws_gen) => {
                continue;
            }
            outcome = connect_events_ws_with_timeout(
                &ws_url,
                &creds.token,
                tls_config.clone(),
                cfg.connect_timeout,
            ) => outcome,
        };

        drop(creds);

        match connect_res {
            WsConnectOutcome::Connected(mut ws) => {
                if !control.is_session_current(ws_gen) {
                    close_ws_best_effort(&mut ws).await;
                    continue;
                }

                last_connected_gen = Some(ws_gen);
                log_realtime(&weak, ws_gen, LogEvent::ControlConnected);
                let connected_at = Instant::now();
                let exit = run_connected_session(
                    &weak,
                    &control,
                    &mut rx,
                    &mut ws,
                    ws_gen,
                    is_reconnect,
                    &cfg,
                )
                .await;

                match exit {
                    SessionExit::Shutdown => return,
                    SessionExit::SessionChanged | SessionExit::Revoked => {
                        backoff_attempt = 0;
                        continue;
                    }
                    SessionExit::Disconnected => {
                        log_realtime(&weak, ws_gen, LogEvent::ControlConnectionLost);
                        if connected_at.elapsed() >= cfg.stable_reset_duration {
                            backoff_attempt = 0;
                        }
                        let delay =
                            compute_backoff(backoff_attempt, cfg.backoff_initial, cfg.backoff_max);
                        backoff_attempt = backoff_attempt.saturating_add(1);
                        if sleep_or_abort(&mut rx, &control, ws_gen, delay).await {
                            return;
                        }
                    }
                }
            }
            WsConnectOutcome::Unauthorized => {
                if control.is_session_current(ws_gen) {
                    let weak_c = weak.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Some(svc) = weak_c.upgrade() {
                            svc.handle_realtime_session_revoked(ws_gen);
                        }
                    })
                    .await;
                }
                backoff_attempt = 0;
            }
            WsConnectOutcome::EndpointUnavailable => {
                backoff_attempt = backoff_attempt.saturating_add(1);
                if sleep_or_abort(&mut rx, &control, ws_gen, cfg.legacy_backoff).await {
                    return;
                }
            }
            WsConnectOutcome::Retryable => {
                log_realtime(&weak, ws_gen, LogEvent::ControlConnectFailed);
                let delay = compute_backoff(backoff_attempt, cfg.backoff_initial, cfg.backoff_max);
                backoff_attempt = backoff_attempt.saturating_add(1);
                if sleep_or_abort(&mut rx, &control, ws_gen, delay).await {
                    return;
                }
            }
        }
    }
}

const WS_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);

pub async fn send_ws_text(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    text: String,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, ws.send(Message::Text(text.into()))).await,
        Ok(Ok(()))
    )
}

pub async fn send_ws_ping(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    timeout: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout, ws.send(Message::Ping(Bytes::new()))).await,
        Ok(Ok(()))
    )
}

pub async fn flush_ws(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    timeout: Duration,
) -> bool {
    matches!(tokio::time::timeout(timeout, ws.flush()).await, Ok(Ok(())))
}

pub async fn close_ws_best_effort(ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>) {
    let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws.close(None)).await;
}

async fn run_connected_session(
    weak: &Weak<DingoService>,
    control: &Arc<RealtimeControl>,
    rx: &mut watch::Receiver<SignalState>,
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    ws_gen: u64,
    is_reconnect: bool,
    cfg: &RealtimeConfig,
) -> SessionExit {
    {
        let sig = *rx.borrow_and_update();
        if sig.shutdown {
            close_ws_best_effort(ws).await;
            return SessionExit::Shutdown;
        }
        if !sig.session_active || sig.ws_yielded || sig.auth_generation != ws_gen {
            close_ws_best_effort(ws).await;
            return SessionExit::SessionChanged;
        }
    }

    let write_timeout = cfg.connect_timeout;

    let initial_device_info = resolve_initial_device_info(cfg).await;
    if let Some((hb_json, _state)) =
        collect_heartbeat_json(weak, control, ws_gen, initial_device_info)
    {
        if !control.is_session_current(ws_gen) {
            close_ws_best_effort(ws).await;
            return SessionExit::SessionChanged;
        }
        if !send_ws_text(ws, hb_json, write_timeout).await {
            return SessionExit::Disconnected;
        }
    } else {
        close_ws_best_effort(ws).await;
        return if control.is_shutdown() {
            SessionExit::Shutdown
        } else {
            SessionExit::SessionChanged
        };
    }

    // Sent once per connection; a new socket repeats it in case the server lost the last one.
    let mut reported_failure = None;
    if !send_engine_failure(weak, control, ws, ws_gen, write_timeout, &mut reported_failure).await {
        return SessionExit::Disconnected;
    }

    let mut config_task: Option<JoinHandle<ConfigSyncOutcome>> = None;
    let mut pending_config_revision: Option<u64> = None;

    let should_reconcile = is_reconnect || {
        weak.upgrade()
            .is_some_and(|svc| svc.realtime_needs_reconcile(ws_gen))
    };
    if should_reconcile && control.is_session_current(ws_gen) {
        config_task = Some(spawn_config_sync_task(weak.clone(), ws_gen, None));
    }

    let mut refresh_task: Option<JoinHandle<()>> = None;
    let mut probe_task: Option<(String, JoinHandle<ProbeOutcome>)> = None;
    let mut send_heartbeat_after_refresh = false;
    let mut send_connections_after_refresh = false;

    let mut watch_enabled = false;
    // Set only by `logs.config`, so an older server never receives an unknown message.
    let mut logs_enabled = false;
    let mut last_rx_at = Instant::now();
    let mut awaiting_pong_since: Option<Instant> = None;

    let mut heartbeat_interval = tokio::time::interval_at(
        (Instant::now() + cfg.heartbeat_interval).into(),
        cfg.heartbeat_interval,
    );
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut watch_interval = tokio::time::interval_at(
        (Instant::now() + cfg.watch_interval).into(),
        cfg.watch_interval,
    );
    watch_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut ping_interval = tokio::time::interval_at(
        (Instant::now() + cfg.ping_interval).into(),
        cfg.ping_interval,
    );
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let yields_ws = weak
        .upgrade()
        .is_some_and(|svc| svc.yields_ws_to_extension());
    let lease_poll_period = Duration::from_secs(1).min(cfg.heartbeat_interval.max(Duration::from_millis(25)));
    let mut lease_poll_interval = tokio::time::interval_at(
        (Instant::now() + lease_poll_period).into(),
        lease_poll_period,
    );
    lease_poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let heartbeat_refresh_age = cfg.heartbeat_interval / 2;
    let watch_refresh_age = (cfg.watch_interval * 3) / 4;

    loop {
        if !control.is_session_current(ws_gen) {
            close_ws_best_effort(ws).await;
            return if control.is_shutdown() {
                SessionExit::Shutdown
            } else {
                SessionExit::SessionChanged
            };
        }

        tokio::select! {
            biased;

            changed = rx.changed() => {
                if changed.is_err() {
                    close_ws_best_effort(ws).await;
                    return SessionExit::Shutdown;
                }
                let sig = *rx.borrow_and_update();
                if sig.shutdown {
                    close_ws_best_effort(ws).await;
                    return SessionExit::Shutdown;
                }
                if !sig.session_active || sig.ws_yielded || sig.auth_generation != ws_gen {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                if let Some((hb_json, state)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                    if !control.is_session_current(ws_gen) {
                        close_ws_best_effort(ws).await;
                        return SessionExit::SessionChanged;
                    }
                    if !send_ws_text(ws, hb_json, write_timeout).await {
                        return SessionExit::Disconnected;
                    }
                    if !send_engine_failure(
                        weak,
                        control,
                        ws,
                        ws_gen,
                        write_timeout,
                        &mut reported_failure,
                    )
                    .await
                    {
                        return SessionExit::Disconnected;
                    }
                    if watch_enabled
                        && state != TunnelState::Connected
                        && let Some(conn_json) = collect_connections_json(weak, control, ws_gen)
                    {
                        if !control.is_session_current(ws_gen) {
                            close_ws_best_effort(ws).await;
                            return SessionExit::SessionChanged;
                        }
                        if !send_ws_text(ws, conn_json, write_timeout).await {
                            return SessionExit::Disconnected;
                        }
                    }
                }
            }

            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_rx_at = Instant::now();
                        awaiting_pong_since = None;
                        match parse_server_event(text.as_str()) {
                            Some(ServerEvent::SessionRevoked) => {
                                if control.is_session_current(ws_gen) {
                                    let weak_c = weak.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Some(svc) = weak_c.upgrade() {
                                            svc.handle_realtime_session_revoked(ws_gen);
                                        }
                                    })
                                    .await;
                                }
                                close_ws_best_effort(ws).await;
                                return SessionExit::Revoked;
                            }
                            Some(ServerEvent::ConfigUpdated { revision }) => {
                                if !control.is_session_current(ws_gen) {
                                    close_ws_best_effort(ws).await;
                                    return SessionExit::SessionChanged;
                                }
                                if config_task.is_none() {
                                    config_task = Some(spawn_config_sync_task(
                                        weak.clone(),
                                        ws_gen,
                                        Some(revision),
                                    ));
                                } else {
                                    pending_config_revision = Some(
                                        pending_config_revision
                                            .map_or(revision, |prev| prev.max(revision)),
                                    );
                                }
                            }
                            Some(ServerEvent::Watch { enabled }) => {
                                let allowed = weak
                                    .upgrade()
                                    .is_some_and(|svc| svc.allows_live_watch_flows());
                                if !allowed {
                                    watch_enabled = false;
                                    send_connections_after_refresh = false;
                                    continue;
                                }
                                let turned_on = enabled && !watch_enabled;
                                watch_enabled = enabled;
                                if turned_on {
                                    watch_interval.reset();
                                    if refresh_task.is_none() {
                                        send_connections_after_refresh = true;
                                        refresh_task = Some(spawn_host_refresh_task(
                                            weak.clone(),
                                            ws_gen,
                                        ));
                                    } else {
                                        send_connections_after_refresh = true;
                                    }
                                } else if !enabled {
                                    send_connections_after_refresh = false;
                                }
                            }
                            Some(ServerEvent::LogsConfig { debug_ms }) => {
                                if let Some(svc) = weak.upgrade() {
                                    svc.realtime_set_log_debug(ws_gen, debug_ms);
                                }
                                logs_enabled = true;
                                if !flush_runtime_logs(weak, control, ws, ws_gen, write_timeout).await {
                                    return SessionExit::Disconnected;
                                }
                            }
                            Some(ServerEvent::Probe(request)) => {
                                if probe_task.is_none() {
                                    let id = request.id.clone();
                                    probe_task =
                                        Some((id, spawn_probe_task(weak.clone(), ws_gen, request)));
                                } else if let Ok(json) = serde_json::to_string(
                                    &ClientEvent::probe_result(request.id, Err("busy")),
                                ) && !send_ws_text(ws, json, write_timeout).await
                                {
                                    return SessionExit::Disconnected;
                                }
                            }
                            None => {}
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        last_rx_at = Instant::now();
                        awaiting_pong_since = None;
                        if !flush_ws(ws, write_timeout).await {
                            return SessionExit::Disconnected;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_rx_at = Instant::now();
                        awaiting_pong_since = None;
                    }
                    Some(Ok(Message::Binary(_))) | Some(Ok(Message::Frame(_))) => {
                        last_rx_at = Instant::now();
                        awaiting_pong_since = None;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        return SessionExit::Disconnected;
                    }
                }
            }

            outcome = async {
                match probe_task.as_mut() {
                    Some((_, handle)) => handle.await,
                    None => std::future::pending().await,
                }
            }, if probe_task.is_some() => {
                if let Some((id, _)) = probe_task.take() {
                    // A session change drops the result with the socket.
                    if !control.is_session_current(ws_gen) {
                        close_ws_best_effort(ws).await;
                        return SessionExit::SessionChanged;
                    }
                    let outcome = outcome.unwrap_or(Err("failed"));
                    if let Ok(json) = serde_json::to_string(&ClientEvent::probe_result(id, outcome))
                        && !send_ws_text(ws, json, write_timeout).await
                    {
                        return SessionExit::Disconnected;
                    }
                }
            }

            sync_res = async {
                match config_task.as_mut() {
                    Some(handle) => handle.await,
                    None => std::future::pending().await,
                }
            }, if config_task.is_some() => {
                config_task = None;
                if !control.is_session_current(ws_gen) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                match sync_res {
                    Ok(ConfigSyncOutcome::Applied { revision, emit_applied }) => {
                        if emit_applied
                            && let Ok(json) = serde_json::to_string(&ClientEvent::ConfigApplied { revision })
                        {
                            if !control.is_session_current(ws_gen) {
                                close_ws_best_effort(ws).await;
                                return SessionExit::SessionChanged;
                            }
                            if !send_ws_text(ws, json, write_timeout).await {
                                return SessionExit::Disconnected;
                            }
                        }
                        if let Some((hb_json, _)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                            if !control.is_session_current(ws_gen) {
                                close_ws_best_effort(ws).await;
                                return SessionExit::SessionChanged;
                            }
                            if !send_ws_text(ws, hb_json, write_timeout).await {
                                return SessionExit::Disconnected;
                            }
                        }
                    }
                    Ok(ConfigSyncOutcome::Failed { revision, failure }) => {
                        if revision > 0
                            && let Ok(json) = serde_json::to_string(&ClientEvent::ConfigFailed { revision, failure })
                        {
                            if !control.is_session_current(ws_gen) {
                                close_ws_best_effort(ws).await;
                                return SessionExit::SessionChanged;
                            }
                            if !send_ws_text(ws, json, write_timeout).await {
                                return SessionExit::Disconnected;
                            }
                        }
                        if let Some((hb_json, _)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                            if !control.is_session_current(ws_gen) {
                                close_ws_best_effort(ws).await;
                                return SessionExit::SessionChanged;
                            }
                            if !send_ws_text(ws, hb_json, write_timeout).await {
                                return SessionExit::Disconnected;
                            }
                        }
                    }
                    Ok(ConfigSyncOutcome::PendingApply) => {
                        if let Some((hb_json, _)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                            if !control.is_session_current(ws_gen) {
                                close_ws_best_effort(ws).await;
                                return SessionExit::SessionChanged;
                            }
                            if !send_ws_text(ws, hb_json, write_timeout).await {
                                return SessionExit::Disconnected;
                            }
                        }
                    }
                    Ok(ConfigSyncOutcome::Unchanged) => {}
                    Ok(ConfigSyncOutcome::Revoked) => {
                        close_ws_best_effort(ws).await;
                        return SessionExit::Revoked;
                    }
                    Ok(ConfigSyncOutcome::StaleSession) | Err(_) => {
                        if !control.is_session_current(ws_gen) {
                            close_ws_best_effort(ws).await;
                            return SessionExit::SessionChanged;
                        }
                    }
                }
                if let Some(next_rev) = pending_config_revision.take()
                    && control.is_session_current(ws_gen)
                {
                    config_task = Some(spawn_config_sync_task(
                        weak.clone(),
                        ws_gen,
                        Some(next_rev),
                    ));
                }
            }

            _refresh_res = async {
                match refresh_task.as_mut() {
                    Some(handle) => handle.await,
                    None => std::future::pending().await,
                }
            }, if refresh_task.is_some() => {
                refresh_task = None;
                if !control.is_session_current(ws_gen) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                if send_heartbeat_after_refresh {
                    send_heartbeat_after_refresh = false;
                    if let Some((hb_json, _)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                        if !control.is_session_current(ws_gen) {
                            close_ws_best_effort(ws).await;
                            return SessionExit::SessionChanged;
                        }
                        if !send_ws_text(ws, hb_json, write_timeout).await {
                            return SessionExit::Disconnected;
                        }
                    }
                }
                if send_connections_after_refresh {
                    send_connections_after_refresh = false;
                    if watch_enabled
                        && let Some(conn_json) = collect_connections_json(weak, control, ws_gen)
                    {
                        if !control.is_session_current(ws_gen) {
                            close_ws_best_effort(ws).await;
                            return SessionExit::SessionChanged;
                        }
                        if !send_ws_text(ws, conn_json, write_timeout).await {
                            return SessionExit::Disconnected;
                        }
                    }
                }
            }

            _ = lease_poll_interval.tick(), if yields_ws => {
                if weak.upgrade().is_some_and(|svc| svc.should_yield_ws_now()) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
            }

            _ = heartbeat_interval.tick() => {
                if yields_ws && weak.upgrade().is_some_and(|svc| svc.should_yield_ws_now()) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                if !control.is_session_current(ws_gen) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                if logs_enabled {
                    if !flush_runtime_logs(weak, control, ws, ws_gen, write_timeout).await {
                        return SessionExit::Disconnected;
                    }
                    // Detached, so a slow host never delays heartbeats.
                    let weak = weak.clone();
                    tokio::task::spawn_blocking(move || {
                        if let Some(svc) = weak.upgrade() {
                            svc.realtime_log_node_health(ws_gen);
                        }
                    });
                }
                let stale_host = host_observation_stale(weak, ws_gen, heartbeat_refresh_age);
                if stale_host && refresh_task.is_none() {
                    send_heartbeat_after_refresh = true;
                    refresh_task = Some(spawn_host_refresh_task(weak.clone(), ws_gen));
                } else if let Some((hb_json, _)) = collect_heartbeat_json(weak, control, ws_gen, None) {
                    if !control.is_session_current(ws_gen) {
                        close_ws_best_effort(ws).await;
                        return SessionExit::SessionChanged;
                    }
                    if !send_ws_text(ws, hb_json, write_timeout).await {
                        return SessionExit::Disconnected;
                    }
                }
            }

            _ = watch_interval.tick(), if watch_enabled => {
                if !control.is_session_current(ws_gen) {
                    close_ws_best_effort(ws).await;
                    return SessionExit::SessionChanged;
                }
                let stale_host = host_observation_stale(weak, ws_gen, watch_refresh_age);
                if stale_host && refresh_task.is_none() {
                    send_connections_after_refresh = true;
                    refresh_task = Some(spawn_host_refresh_task(weak.clone(), ws_gen));
                } else if let Some(conn_json) = collect_connections_json(weak, control, ws_gen) {
                    if !control.is_session_current(ws_gen) {
                        close_ws_best_effort(ws).await;
                        return SessionExit::SessionChanged;
                    }
                    if !send_ws_text(ws, conn_json, write_timeout).await {
                        return SessionExit::Disconnected;
                    }
                }
            }

            _ = ping_interval.tick() => {
                if awaiting_pong_since.is_none() && last_rx_at.elapsed() >= cfg.ping_interval {
                    if !send_ws_ping(ws, write_timeout).await {
                        return SessionExit::Disconnected;
                    }
                    awaiting_pong_since = Some(Instant::now());
                }
            }

            _ = async {
                if let Some(since) = awaiting_pong_since {
                    tokio::time::sleep_until((since + cfg.pong_timeout).into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if awaiting_pong_since.is_some() => {
                log_realtime(weak, ws_gen, LogEvent::ControlHeartbeatTimeout);
                close_ws_best_effort(ws).await;
                return SessionExit::Disconnected;
            }
        }
    }
}

fn log_realtime(weak: &Weak<DingoService>, ws_gen: u64, event: LogEvent) {
    if let Some(svc) = weak.upgrade() {
        svc.realtime_log(ws_gen, event);
    }
}

/// Returns `false` when the socket failed; the unsent batch is kept for the next connection.
async fn flush_runtime_logs(
    weak: &Weak<DingoService>,
    control: &RealtimeControl,
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    ws_gen: u64,
    write_timeout: Duration,
) -> bool {
    if !control.is_session_current(ws_gen) {
        return true;
    }
    let Some(svc) = weak.upgrade() else {
        return true;
    };
    let entries = svc.realtime_take_logs(ws_gen);
    if entries.is_empty() {
        return true;
    }
    let event = ClientEvent::Logs { entries };
    let Ok(json) = serde_json::to_string(&event) else {
        return true;
    };
    let sent = send_ws_text(ws, json, write_timeout).await;
    if !sent && let ClientEvent::Logs { entries } = event {
        svc.realtime_restore_logs(ws_gen, entries);
    }
    sent
}

/// Returns `false` when the socket failed. A stale session sends nothing.
async fn send_engine_failure(
    weak: &Weak<DingoService>,
    control: &RealtimeControl,
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    ws_gen: u64,
    write_timeout: Duration,
    reported: &mut Option<(u64, ConfigFailure)>,
) -> bool {
    let pending = weak
        .upgrade()
        .and_then(|svc| svc.realtime_engine_failure(ws_gen));
    let Some((revision, failure)) = pending else {
        return true;
    };
    if *reported == Some((revision, failure)) || !control.is_session_current(ws_gen) {
        return true;
    }
    let Ok(json) = serde_json::to_string(&ClientEvent::ConfigFailed { revision, failure }) else {
        return true;
    };
    *reported = Some((revision, failure));
    send_ws_text(ws, json, write_timeout).await
}

fn spawn_config_sync_task(
    weak: Weak<DingoService>,
    ws_gen: u64,
    pushed_revision: Option<u64>,
) -> JoinHandle<ConfigSyncOutcome> {
    tokio::task::spawn_blocking(move || {
        let Some(svc) = weak.upgrade() else {
            return ConfigSyncOutcome::StaleSession;
        };
        svc.handle_realtime_config_sync(ws_gen, pushed_revision)
    })
}

fn spawn_host_refresh_task(weak: Weak<DingoService>, ws_gen: u64) -> JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        let Some(svc) = weak.upgrade() else {
            return;
        };
        svc.refresh_realtime_host_state(ws_gen);
    })
}

type ProbeOutcome = Result<Vec<ProbeRow>, &'static str>;

/// The host call runs apart from the socket loop, so heartbeats continue. A host that outlives
/// the timeout keeps the service's probe slot until it returns.
fn spawn_probe_task(
    weak: Weak<DingoService>,
    ws_gen: u64,
    request: ProbeRequest,
) -> JoinHandle<ProbeOutcome> {
    tokio::spawn(async move {
        let timeout = request.kind.device_timeout();
        let call = tokio::task::spawn_blocking(move || {
            let svc = weak.upgrade().ok_or("failed")?;
            svc.run_realtime_probe(ws_gen, request)
        });
        match tokio::time::timeout(timeout, call).await {
            Ok(joined) => joined.unwrap_or(Err("failed")),
            Err(_) => Err("timeout"),
        }
    })
}

fn host_observation_stale(weak: &Weak<DingoService>, ws_gen: u64, max_age: Duration) -> bool {
    let Some(svc) = weak.upgrade() else {
        return false;
    };
    svc.realtime_host_stale(ws_gen, max_age)
}

pub async fn resolve_initial_device_info(cfg: &RealtimeConfig) -> Option<DeviceInfo> {
    if let Some(override_info) = &cfg.device_info_override {
        return override_info.clone().and_then(DeviceInfo::sanitize);
    }
    if let Some(cached) = crate::device_info::cached_if_initialized() {
        return cached.cloned();
    }
    tokio::task::spawn_blocking(|| crate::device_info::current().cloned())
        .await
        .ok()
        .flatten()
}

fn collect_heartbeat_json(
    weak: &Weak<DingoService>,
    control: &RealtimeControl,
    ws_gen: u64,
    device_info: Option<DeviceInfo>,
) -> Option<(String, TunnelState)> {
    if !control.is_session_current(ws_gen) {
        return None;
    }
    let event = {
        let svc = weak.upgrade()?;
        svc.realtime_heartbeat_event(ws_gen, device_info)?
    };
    let state = match event {
        ClientEvent::Heartbeat { state, .. } => state,
        _ => return None,
    };
    if !control.is_session_current(ws_gen) {
        return None;
    }
    let json = serde_json::to_string(&event).ok()?;
    Some((json, state))
}

fn collect_connections_json(
    weak: &Weak<DingoService>,
    control: &RealtimeControl,
    ws_gen: u64,
) -> Option<String> {
    if !control.is_session_current(ws_gen) {
        return None;
    }
    let (active_flows, base_partial) = {
        let svc = weak.upgrade()?;
        svc.realtime_active_flows(ws_gen)?
    };
    if !control.is_session_current(ws_gen) {
        return None;
    }
    let (_event, json) = build_connections_event(active_flows, base_partial);
    Some(json)
}

async fn wait_until_active_or_shutdown(
    rx: &mut watch::Receiver<SignalState>,
    control: &RealtimeControl,
) -> bool {
    loop {
        if control.is_shutdown() {
            return true;
        }
        if control.is_session_active() {
            return false;
        }
        if rx.changed().await.is_err() {
            return true;
        }
        let sig = *rx.borrow_and_update();
        if sig.shutdown {
            return true;
        }
        if sig.session_active && !sig.ws_yielded {
            return false;
        }
    }
}

async fn wait_for_any_signal(
    rx: &mut watch::Receiver<SignalState>,
    control: &RealtimeControl,
) -> bool {
    if control.is_shutdown() {
        return true;
    }
    if rx.changed().await.is_err() {
        return true;
    }
    rx.borrow_and_update().shutdown
}

async fn wait_until_shutdown(
    rx: &mut watch::Receiver<SignalState>,
    control: &RealtimeControl,
) -> bool {
    loop {
        if control.is_shutdown() {
            return true;
        }
        if rx.changed().await.is_err() {
            return true;
        }
        if rx.borrow_and_update().shutdown {
            return true;
        }
    }
}

async fn wait_for_session_abort(
    rx: &mut watch::Receiver<SignalState>,
    control: &RealtimeControl,
    ws_gen: u64,
) {
    loop {
        if !control.is_session_current(ws_gen) {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
        let sig = *rx.borrow_and_update();
        if sig.shutdown || !sig.session_active || sig.ws_yielded || sig.auth_generation != ws_gen {
            return;
        }
    }
}

async fn sleep_or_abort(
    rx: &mut watch::Receiver<SignalState>,
    control: &RealtimeControl,
    ws_gen: u64,
    delay: Duration,
) -> bool {
    tokio::select! {
        biased;
        _ = wait_for_session_abort(rx, control, ws_gen) => control.is_shutdown(),
        _ = tokio::time::sleep(delay) => control.is_shutdown(),
    }
}

/// Compute bounded exponential backoff with lightweight ±20% jitter.
pub fn compute_backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    let min_ms = initial.as_millis().max(1) as u64;
    let max_ms = max.as_millis().max(min_ms as u128) as u64;
    let shift = attempt.min(16);
    let base_ms = min_ms
        .saturating_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX))
        .min(max_ms);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let pct = 80 + (nanos % 41);
    let jittered = base_ms.saturating_mul(pct) / 100;
    Duration::from_millis(jittered.clamp(1, max_ms))
}
