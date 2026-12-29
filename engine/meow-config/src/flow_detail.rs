//! The structured `detail` object of a Dingo flow row, shared by all four hosts.
//!
//! Everything here comes from what the engine observed: the connection's own
//! [`ConnNotes`], typed dial errors, the flow's first bytes in the clear, and the
//! node a dial actually reached ([`note_node`], called by `WrappedProxy`). What was
//! not observed stays absent. Notes and error texts are only read, never emitted:
//! every value is an enum, a fixed protocol identifier, a port, or a name
//! [`hop_name`] accepted.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use meow_common::conn_note;
use meow_common::conn_notes::{self, ConnNotes};
use meow_common::{ConnType, MeowError, Metadata, Network, ProxyAdapter};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Most client bytes kept while a ClientHello or request line is incomplete.
const PROBE_CAP: usize = 8192;

const NODE_DIALED: &str = "Dingo node dialed: ";
const NODE_OVER: &str = "Dingo node over chain: ";
const NODE_FAILED: &str = "Dingo node failed: ";
const APP_PROTOCOL: &str = "Dingo app protocol: ";

macro_rules! tokens {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            fn parse(text: &str) -> Option<Self> {
                match text { $($text => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

tokens! {
    /// Where the flow is, or where it ended.
    Stage {
        Dns => "dns",
        Routing => "routing",
        Dial => "dial",
        Handshake => "handshake",
        Relay => "relay",
    }
}

tokens! {
    Reason {
        NoAvailableNodes => "noAvailableNodes",
        DnsFailed => "dnsFailed",
        ConnectionRefused => "connectionRefused",
        ConnectionReset => "connectionReset",
        ConnectionClosed => "connectionClosed",
        NetworkUnreachable => "networkUnreachable",
        TlsFailed => "tlsFailed",
        AuthFailed => "authFailed",
        Timeout => "timeout",
        UdpUnsupported => "udpUnsupported",
        WriteFailed => "writeFailed",
        NoResponse => "noResponse",
        Unknown => "unknown",
    }
}

tokens! {
    /// What the client spoke in its own first bytes. `Https` is a ClientHello that
    /// offers HTTP over ALPN; any other ClientHello is `Tls`.
    AppProtocol {
        Http => "http",
        Tls => "tls",
        Https => "https",
        Quic => "quic",
        Dns => "dns",
    }
}

/// `Confirmed`: the node was dialed, or the rule blocked the flow. `Planned`: a
/// group had a choice but no dial of it was seen. `Unresolved`: no choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteState {
    Confirmed,
    Planned,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub stage: Stage,
    pub reason: Reason,
}

impl Failure {
    pub const fn new(stage: Stage, reason: Reason) -> Self {
        Self { stage, reason }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<Stage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_protocol: Option<AppProtocol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_state: Option<RouteState>,
    /// The rule's target when it is a group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl FlowDetail {
    /// `None` when nothing is known, so the row omits `detail` altogether.
    pub fn into_option(self) -> Option<Self> {
        (self != Self::default()).then_some(self)
    }

    #[must_use]
    pub fn failed(mut self, failure: Failure) -> Self {
        self.success = Some(false);
        self.stage = Some(failure.stage);
        self.reason = Some(failure.reason);
        if failure.reason == Reason::NoAvailableNodes
            && self.route_state != Some(RouteState::Confirmed)
        {
            self.route_state = Some(RouteState::Unresolved);
            self.node = None;
            self.proxy_protocol = None;
        }
        self
    }

    /// The rule or the group's choice rejected the flow: nothing was dialed.
    #[must_use]
    pub fn blocked(mut self) -> Self {
        self.success = None;
        self.reason = None;
        self.stage = Some(Stage::Routing);
        self.route_state = Some(RouteState::Confirmed);
        self.node = None;
        self.proxy_protocol = None;
        self
    }
}

// ---------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------

/// Whether `err` describes a timeout. The OS code decides when the text has one:
/// Windows localizes the message.
pub fn is_timeout_text(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    os_error_kind(&lower) == Some(io::ErrorKind::TimedOut)
        || (lower.contains("exceeded the ") && lower.contains("deadline"))
        || lower.contains("timed out")
        || lower.contains("idle timeout")
        || lower.contains("connect timeout")
        || lower.contains("handshake timeout")
        || lower.contains("deadline has elapsed")
        || lower == "timeout"
        || lower.ends_with(": timeout")
        || lower.ends_with(" timeout")
}

fn os_error_kind(lower: &str) -> Option<io::ErrorKind> {
    let (_, rest) = lower.rsplit_once("(os error ")?;
    let code = rest.split_once(')')?.0.parse().ok()?;
    Some(io::Error::from_raw_os_error(code).kind())
}

fn kind_reason(kind: io::ErrorKind) -> Option<Reason> {
    Some(match kind {
        io::ErrorKind::ConnectionRefused => Reason::ConnectionRefused,
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
            Reason::ConnectionReset
        }
        io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkDown => Reason::NetworkUnreachable,
        io::ErrorKind::TimedOut => Reason::Timeout,
        _ => return None,
    })
}

fn has_any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|word| text.contains(word))
}

fn is_tls_text(lower: &str) -> bool {
    has_any(
        lower,
        &[
            "tls handshake",
            "tls connect",
            "relay tls",
            "tls:",
            "certificate verif",
            "[ssl",
            "ssl routines",
        ],
    )
}

fn text_reason(lower: &str) -> Reason {
    if lower.ends_with("no proxy available") || lower.ends_with("no proxy selected") {
        return Reason::NoAvailableNodes;
    }
    // Ahead of the generic words: these texts end in the looked-up hostname.
    if has_any(
        lower,
        &[
            "dns error:",
            "failed to resolve ",
            "cannot resolve ",
            "failed to lookup address",
        ],
    ) {
        return Reason::DnsFailed;
    }
    if let Some(reason) = os_error_kind(lower).and_then(kind_reason) {
        return reason;
    }
    if is_timeout_text(lower) {
        Reason::Timeout
    } else if lower.contains("connection refused") {
        Reason::ConnectionRefused
    } else if has_any(lower, &["connection reset", "connection aborted"]) {
        Reason::ConnectionReset
    } else if has_any(
        lower,
        &[
            "network is unreachable",
            "host is unreachable",
            "no route to host",
        ],
    ) {
        Reason::NetworkUnreachable
    } else if has_any(
        lower,
        &[
            "authentication failed",
            "auth: ",
            "authentication status is not",
        ],
    ) {
        Reason::AuthFailed
    } else if is_tls_text(lower) {
        Reason::TlsFailed
    } else {
        Reason::Unknown
    }
}

fn dial_stage(reason: Reason, lower: &str, direct: bool) -> Stage {
    match reason {
        Reason::NoAvailableNodes => Stage::Routing,
        Reason::DnsFailed => Stage::Dns,
        Reason::TlsFailed | Reason::AuthFailed => Stage::Handshake,
        // A node's server resets a dial only once it accepted the connection.
        Reason::ConnectionReset if !direct => Stage::Handshake,
        _ if lower.contains("handshake") || is_tls_text(lower) => Stage::Handshake,
        _ => Stage::Dial,
    }
}

fn classify_dial_text(text: &str, direct: bool) -> Failure {
    let lower = text.to_ascii_lowercase();
    let reason = text_reason(&lower);
    Failure::new(dial_stage(reason, &lower, direct), reason)
}

/// Classify a failed `dial_tcp`/`dial_udp`.
pub fn classify_dial_error(err: &MeowError, network: Network, direct: bool) -> Failure {
    if network == Network::Udp && err.is_capability_error() {
        return Failure::new(Stage::Dial, Reason::UdpUnsupported);
    }
    let handshake = |reason| Failure::new(Stage::Handshake, reason);
    match err {
        MeowError::NoProxyAvailable => Failure::new(Stage::Routing, Reason::NoAvailableNodes),
        MeowError::Dns(_) => Failure::new(Stage::Dns, Reason::DnsFailed),
        MeowError::ProxyAuthFailed
        | MeowError::NoAcceptableMethod
        | MeowError::HttpConnectFailed(401 | 407) => handshake(Reason::AuthFailed),
        MeowError::HttpConnectFailed(_) => handshake(Reason::Unknown),
        // RFC 1928 replies: the proxy's own dial of the destination failed.
        MeowError::Socks5ConnectFailed(code) => handshake(match code {
            3 | 4 => Reason::NetworkUnreachable,
            5 => Reason::ConnectionRefused,
            _ => Reason::Unknown,
        }),
        MeowError::RelayHopFailed { source, .. } => classify_dial_error(source, network, direct),
        MeowError::Io(e) => {
            let lower = e.to_string().to_ascii_lowercase();
            let mut reason = kind_reason(e.kind()).unwrap_or_else(|| text_reason(&lower));
            // Only a connection that was accepted can end.
            let ended = matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
            );
            if ended && !direct {
                // It hung up with a reply still owed. A broken pipe names only our own write.
                if reason == Reason::Unknown && e.kind() == io::ErrorKind::UnexpectedEof {
                    reason = Reason::ConnectionClosed;
                }
                return handshake(reason);
            }
            Failure::new(dial_stage(reason, &lower, direct), reason)
        }
        other => classify_dial_text(&other.to_string(), direct),
    }
}

/// Classify an error of an established flow. `writing` marks a failed send.
pub fn classify_relay_error(err: &MeowError, writing: bool) -> Failure {
    let reason = match err {
        MeowError::Io(e) => kind_reason(e.kind()),
        _ => None,
    };
    let failure = classify_relay_text(&err.to_string(), writing);
    Failure::new(Stage::Relay, reason.unwrap_or(failure.reason))
}

fn classify_relay_text(text: &str, writing: bool) -> Failure {
    let lower = text.to_ascii_lowercase();
    let reason = match text_reason(&lower) {
        Reason::Unknown
            if writing
                || lower.contains("broken pipe")
                || os_error_kind(&lower) == Some(io::ErrorKind::BrokenPipe) =>
        {
            Reason::WriteFailed
        }
        reason => reason,
    };
    Failure::new(Stage::Relay, reason)
}

// ---------------------------------------------------------------------------
// The node a dial reaches
// ---------------------------------------------------------------------------

tokio::task_local! {
    /// Set while a node dials, so the `dialer-proxy` hops and proxied DNS lookups
    /// inside that dial are not mistaken for the node itself.
    static DIALING_NODE: ();
}

/// Run a node's dial and note on the current connection which node it was and how
/// the dial failed. `over_chain` marks a node handshaking over another hop's stream.
/// Groups pick at dial time, so this names the node a round-robin group really used
/// where peeking beforehand can name another. Without notes it only runs `dial`.
pub(crate) async fn note_node<T>(
    node: &dyn ProxyAdapter,
    metadata: &Metadata,
    over_chain: bool,
    dial: Pin<&mut (dyn Future<Output = meow_common::Result<T>> + Send)>,
) -> meow_common::Result<T> {
    let nested = DIALING_NODE.try_with(|()| ()).is_ok();
    if nested || metadata.is_internal() || !conn_notes::recording() {
        return dial.await;
    }
    let prefix = if over_chain { NODE_OVER } else { NODE_DIALED };
    conn_note!(Dial, "{prefix}{} {}", node.adapter_type(), node.name());
    let result = DIALING_NODE.scope((), dial).await;
    if let Err(err) = &result {
        let direct = AdapterKind::of(node) == Some(AdapterKind::Node(Some("direct")));
        let failure = classify_dial_error(err, metadata.network, direct);
        conn_note!(
            Dial,
            "{NODE_FAILED}{} {}",
            failure.stage.as_str(),
            failure.reason.as_str()
        );
    }
    result
}

/// What an `AdapterType`'s name says about a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdapterKind {
    Group,
    /// Rejects or skips; never dials.
    Blocked,
    Node(Option<&'static str>),
}

impl AdapterKind {
    fn of(adapter: &dyn ProxyAdapter) -> Option<Self> {
        Self::parse(&adapter.adapter_type().to_string())
    }

    fn parse(adapter_type: &str) -> Option<Self> {
        Some(match adapter_type {
            "Selector" | "Fallback" | "URLTest" | "LoadBalance" | "Relay" => Self::Group,
            "Reject" | "RejectDrop" | "Pass" | "PassRule" | "Rematch" => Self::Blocked,
            "Direct" | "Compatible" => Self::Node(Some("direct")),
            "Shadowsocks" => Self::Node(Some("shadowsocks")),
            "Socks5" => Self::Node(Some("socks5")),
            "Http" => Self::Node(Some("http")),
            "Vmess" => Self::Node(Some("vmess")),
            "Vless" => Self::Node(Some("vless")),
            "Trojan" => Self::Node(Some("trojan")),
            "Hysteria2" => Self::Node(Some("hysteria2")),
            "TrustTunnel" => Self::Node(Some("trusttunnel")),
            "AnyTLS" => Self::Node(Some("anytls")),
            "Snell" => Self::Node(Some("snell")),
            "WireGuard" => Self::Node(Some("wireguard")),
            "Masque" => Self::Node(Some("masque")),
            "Dns" => Self::Node(Some("dns")),
            "Unavailable" => Self::Node(None),
            _ => return None,
        })
    }
}

/// What a connection's notes say, in the order they were written.
#[derive(Debug, Default)]
struct Observed {
    /// The tunnel started the dial. Earlier node notes belong to DNS lookups.
    dialing: bool,
    target_kind: Option<AdapterKind>,
    node: Option<(String, AdapterKind)>,
    node_failure: Option<Failure>,
    dns_failed: bool,
    connected: bool,
    closed: bool,
    failure: Option<Failure>,
    app_protocol: Option<AppProtocol>,
}

impl Observed {
    /// `target` is the rule's target, whose type the tunnel's dial note carries.
    fn tcp(texts: &[String], target: &str) -> Self {
        let mut seen = Self::default();
        seen.read(texts, target);
        seen
    }

    /// The notes of a bare UDP dial, which the tunnel does not announce.
    fn udp(texts: &[String]) -> Self {
        let mut seen = Self {
            dialing: true,
            ..Self::default()
        };
        seen.read(texts, "");
        seen
    }

    fn read(&mut self, texts: &[String], target: &str) {
        let mut front_hop = false;
        for text in texts {
            if let Some(name) = text.strip_prefix(APP_PROTOCOL) {
                self.app_protocol = AppProtocol::parse(name).or(self.app_protocol);
            } else if text.starts_with("Dialing ") {
                if text.contains(" via dialer-proxy ") {
                    // The next node dialed carries the chain; the flow's own node
                    // follows over its stream.
                    front_hop = true;
                } else if !self.dialing {
                    self.dialing = true;
                    self.dns_failed = false;
                    self.target_kind = target_kind(text, target);
                }
            } else if !self.dialing {
                continue;
            } else if let Some(node) = text.strip_prefix(NODE_OVER) {
                front_hop = false;
                self.set_node(node);
            } else if let Some(node) = text.strip_prefix(NODE_DIALED) {
                if !front_hop {
                    self.set_node(node);
                }
            } else if let Some(failure) = text.strip_prefix(NODE_FAILED) {
                self.node_failure = failure.split_once(' ').and_then(|(stage, reason)| {
                    Some(Failure::new(Stage::parse(stage)?, Reason::parse(reason)?))
                });
            } else if text.starts_with("Connected in ") {
                self.connected = true;
            } else if let Some(rest) = text.strip_prefix("Failed after ") {
                let err = rest.split_once(": ").map_or(rest, |(_, err)| err);
                let direct = matches!(
                    self.node
                        .as_ref()
                        .map(|(_, kind)| *kind)
                        .or(self.target_kind),
                    Some(AdapterKind::Node(Some("direct")))
                );
                self.failure = Some(self.dial_failure(classify_dial_text(err, direct)));
            } else if let Some(err) = text.strip_prefix("Writing the buffered request failed: ") {
                self.failure = Some(classify_relay_text(err, true));
            } else if let Some(err) = text.strip_prefix("Ended with an error: ") {
                self.failure = Some(classify_relay_text(err, false));
            } else if text.starts_with("Closed: ") {
                self.closed = true;
            } else if !self.connected {
                self.read_dns(text);
            }
        }
    }

    fn set_node(&mut self, note: &str) {
        let Some((kind, name)) = note.split_once(' ') else {
            return;
        };
        if let Some(kind) = AdapterKind::parse(kind) {
            self.node = Some((name.to_owned(), kind));
            self.node_failure = None;
        }
    }

    /// The resolver's own notes, so a dial that died looking up a server says so.
    fn read_dns(&mut self, text: &str) {
        if (text.contains(" failed for ") && text.contains(" ms: "))
            || text.contains(" has no address for ")
            || text.ends_with("query dropped")
        {
            self.dns_failed = true;
        } else if text.contains(" answered ")
            || text.starts_with("Cached: ")
            || text.starts_with("hosts: ")
        {
            self.dns_failed = false;
        }
    }

    /// The node's typed failure outranks `outer`, the same error seen as text or
    /// through a group, except when no node was picked.
    fn dial_failure(&self, outer: Failure) -> Failure {
        let mut failure = match self.node_failure {
            Some(failure) if outer.reason != Reason::NoAvailableNodes => failure,
            _ => outer,
        };
        if self.dns_failed && matches!(failure.reason, Reason::Unknown | Reason::Timeout) {
            failure.stage = Stage::Dns;
            if failure.reason == Reason::Unknown {
                failure.reason = Reason::DnsFailed;
            }
        }
        failure
    }
}

/// The type in the tunnel's `Dialing <address> via <target> (<type>)`.
fn target_kind(text: &str, target: &str) -> Option<AdapterKind> {
    let (head, kind) = text.strip_suffix(')')?.rsplit_once(" (")?;
    head.strip_suffix(target)?.strip_suffix(" via ")?;
    AdapterKind::parse(kind)
}

/// Most hops a route may have, and characters a hop's name may have, as in Dingo's core
/// and server.
pub const MAX_ROUTE_HOPS: usize = 16;
pub const MAX_HOP_CHARS: usize = 128;

/// A proxy or group name that may leave the engine, unchanged but for outer whitespace.
fn hop_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    let address = name.split_once('/').map_or(name, |(address, _)| address);
    let address = address
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(address);
    let refused = name.is_empty()
        || name.chars().count() > MAX_HOP_CHARS
        || raw.chars().any(char::is_control)
        || name.contains("://")
        || name.contains('@')
        || address.parse::<IpAddr>().is_ok()
        || name.parse::<SocketAddr>().is_ok();
    (!refused).then(|| name.to_owned())
}

/// The whole chain, leaf first, or nothing: with a hop missing or cut off, the rest
/// would read as a real path the flow never took.
pub fn route<'a>(chain: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let hops: Option<Vec<String>> = chain.into_iter().map(hop_name).collect();
    hops.filter(|hops| hops.len() <= MAX_ROUTE_HOPS)
        .unwrap_or_default()
}

fn set_route(
    detail: &mut FlowDetail,
    target: &str,
    is_group: bool,
    node: Option<(&str, AdapterKind)>,
    planned: Option<(&str, AdapterKind)>,
) {
    if is_group {
        detail.group = hop_name(target);
    }
    let (state, chosen) = match (node, planned) {
        (Some(node), _) => (RouteState::Confirmed, node),
        (None, Some(node)) => (RouteState::Planned, node),
        (None, None) => return,
    };
    match chosen {
        // A group is never the node: it had nothing to pick.
        (_, AdapterKind::Group) => detail.route_state = Some(RouteState::Unresolved),
        (_, AdapterKind::Blocked) => detail.route_state = Some(state),
        (name, AdapterKind::Node(protocol)) => {
            detail.route_state = Some(state);
            detail.node = hop_name(name);
            detail.proxy_protocol = protocol;
        }
    }
}

/// The parts of a TCP row its detail is derived from.
pub struct TcpFlow<'a> {
    pub metadata: &'a Metadata,
    /// The tunnel's chain, peeked before the dial: leaf first, rule target last.
    pub chains: &'a [Arc<str>],
    pub notes: Option<&'a ConnNotes>,
    pub closed: bool,
    pub blocked: bool,
    pub uploaded: u64,
    pub downloaded: u64,
}

pub fn tcp_detail(flow: &TcpFlow<'_>) -> Option<FlowDetail> {
    let texts = flow.notes.map(ConnNotes::texts).unwrap_or_default();
    let target = flow.chains.last().map_or("", AsRef::as_ref);
    let seen = Observed::tcp(&texts, target);
    let mut detail = FlowDetail {
        port: (flow.metadata.dst_port != 0).then_some(flow.metadata.dst_port),
        app_protocol: seen.app_protocol.or_else(|| {
            // The HTTP listener parsed this request itself.
            (flow.metadata.conn_type == ConnType::Http).then_some(AppProtocol::Http)
        }),
        ..FlowDetail::default()
    };

    let behind_group = flow.chains.len() > 1;
    let is_group = behind_group || seen.target_kind == Some(AdapterKind::Group);
    let node = match &seen.node {
        Some((name, kind)) => Some((name.as_str(), *kind)),
        None if is_group => None,
        None => seen.target_kind.map(|kind| (target, kind)),
    };
    set_route(&mut detail, target, is_group, node, None);
    if node.is_none() && is_group {
        // The peeked leaf may itself be an empty group, so it is not named.
        detail.route_state = Some(if behind_group {
            RouteState::Planned
        } else {
            RouteState::Unresolved
        });
    }

    if flow.blocked {
        return Some(detail.blocked());
    }
    if let (true, Some(failure)) = (flow.closed, seen.failure) {
        return Some(detail.failed(failure));
    }
    if seen.connected {
        detail.stage = Some(Stage::Relay);
    } else if seen.dialing {
        detail.stage = Some(Stage::Dial);
    }
    if flow.closed && seen.closed {
        if flow.downloaded > 0 {
            detail.success = Some(true);
        } else if flow.uploaded > 0 {
            // Many proxies report an unreachable destination only by hanging up.
            detail.reason = Some(Reason::NoResponse);
        }
    }
    detail.into_option()
}

/// Run a UDP dial and collect what it noted, for [`udp_detail`].
pub async fn watch_udp_dial<F: Future>(dial: F) -> (F::Output, ConnNotes) {
    let notes = ConnNotes::new();
    let output = ConnNotes::scope(Some(notes.clone()), dial).await;
    (output, notes)
}

/// The route part of a UDP flow's detail. `notes` is the dial's, once there was one.
pub fn udp_detail(
    target: &dyn ProxyAdapter,
    metadata: &Metadata,
    app_protocol: Option<AppProtocol>,
    notes: Option<&ConnNotes>,
) -> FlowDetail {
    let mut detail = FlowDetail {
        port: (metadata.dst_port != 0).then_some(metadata.dst_port),
        app_protocol,
        ..FlowDetail::default()
    };
    let seen = Observed::udp(&notes.map(ConnNotes::texts).unwrap_or_default());
    let mut hop = target.unwrap_proxy(metadata, false);
    let is_group = hop.is_some() || AdapterKind::of(target) == Some(AdapterKind::Group);
    let mut peeked = None;
    for _ in 0..MAX_ROUTE_HOPS {
        let Some(next) = hop else { break };
        hop = next.unwrap_proxy(metadata, false);
        peeked = Some(next);
    }
    let leaf: &dyn ProxyAdapter = match &peeked {
        Some(leaf) => leaf.as_ref(),
        None => target,
    };
    // A chain longer than the walk has a leaf that was not reached.
    let planned = AdapterKind::of(leaf)
        .filter(|_| hop.is_none())
        .map(|kind| (leaf.name(), kind));
    let node = match &seen.node {
        Some((name, kind)) => Some((name.as_str(), *kind)),
        // No group chose anything, so the dial can only have used the target.
        None if !is_group && notes.is_some() => planned,
        None => None,
    };
    set_route(&mut detail, target.name(), is_group, node, planned);
    detail
}

/// Classify a failed UDP dial together with what it noted.
pub fn udp_dial_failure(err: &MeowError, notes: &ConnNotes) -> Failure {
    Observed::udp(&notes.texts()).dial_failure(classify_dial_error(err, Network::Udp, false))
}

/// The detail of a live UDP flow and how it ended.
#[derive(Debug, Default)]
pub struct UdpDetail {
    base: FlowDetail,
    failure: OnceLock<Failure>,
    interrupted: AtomicBool,
}

impl UdpDetail {
    pub fn new(base: FlowDetail) -> Self {
        Self {
            base,
            ..Self::default()
        }
    }

    /// Keeps the first failure; later ones are its consequences.
    pub fn fail(&self, failure: Failure) {
        let _ = self.failure.set(failure);
    }

    /// The engine ended the flow itself (reload, network change), so silence or a
    /// reply so far says nothing about the outcome.
    pub fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Relaxed);
    }

    pub fn active(&self) -> Option<FlowDetail> {
        let mut detail = self.base.clone();
        detail.stage = Some(Stage::Relay);
        detail.into_option()
    }

    /// UDP has no close. Being recycled is no success by itself: that takes a reply.
    pub fn ended(&self, uploaded: u64, downloaded: u64) -> Option<FlowDetail> {
        if let Some(failure) = self.failure.get() {
            return Some(self.base.clone().failed(*failure));
        }
        let mut detail = self.active()?;
        if !self.interrupted.load(Ordering::Relaxed) && uploaded > 0 {
            if downloaded > 0 {
                detail.success = Some(true);
            } else {
                detail.reason = Some(Reason::NoResponse);
            }
        }
        Some(detail)
    }
}

// ---------------------------------------------------------------------------
// Application protocol
// ---------------------------------------------------------------------------

enum Probe {
    Found(AppProtocol),
    /// Undecided, with what is certain so far.
    More(Option<AppProtocol>),
    Other,
}

fn probe_tcp(buf: &[u8]) -> Probe {
    if buf.first() == Some(&0x16) {
        probe_tls(buf)
    } else {
        probe_http(buf)
    }
}

/// A complete HTTP/1.x request line, or the HTTP/2 preface.
fn probe_http(buf: &[u8]) -> Probe {
    const METHODS: [&[u8]; 10] = [
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"CONNECT ",
        b"OPTIONS ",
        b"TRACE ",
        b"PATCH ",
        b"PRI ",
    ];
    if !METHODS
        .iter()
        .any(|method| buf.starts_with(method) || method.starts_with(buf))
    {
        return Probe::Other;
    }
    let Some(end) = buf.iter().position(|&b| b == b'\n') else {
        return Probe::More(None);
    };
    let line = buf[..end].strip_suffix(b"\r").unwrap_or(&buf[..end]);
    let mut parts = line.split(|&b| b == b' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(b"PRI"), Some(b"*"), Some(b"HTTP/2.0"), None) => Probe::Found(AppProtocol::Http),
        (Some(_), Some(target), Some(b"HTTP/1.1" | b"HTTP/1.0"), None) if !target.is_empty() => {
            Probe::Found(AppProtocol::Http)
        }
        _ => Probe::Other,
    }
}

fn be16(buf: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *buf.get(at)?,
        *buf.get(at + 1)?,
    ])))
}

/// A ClientHello, possibly split across records. It travels in the clear.
fn probe_tls(buf: &[u8]) -> Probe {
    let mut hello = Vec::new();
    let mut rest = buf;
    loop {
        if rest.first().is_some_and(|&b| b != 0x16) || rest.get(1).is_some_and(|&b| b != 3) {
            return Probe::Other;
        }
        let Some(len) = be16(rest, 3) else { break };
        if len == 0 || len > 16384 {
            return Probe::Other;
        }
        let body = &rest[5..];
        hello.extend_from_slice(&body[..len.min(body.len())]);
        if body.len() <= len {
            break;
        }
        rest = &body[len..];
    }
    // Handshake type 1 with its 24-bit length, then legacy_version 3.x.
    if hello.first().is_some_and(|&b| b != 1) || hello.get(4).is_some_and(|&b| b != 3) {
        return Probe::Other;
    }
    if hello.len() < 6 {
        return Probe::More(None);
    }
    let needed = usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]);
    match hello.get(4..4 + needed) {
        Some(body) if offers_http(body) => Probe::Found(AppProtocol::Https),
        Some(_) => Probe::Found(AppProtocol::Tls),
        None => Probe::More(Some(AppProtocol::Tls)),
    }
}

fn offers_http(hello: &[u8]) -> bool {
    alpn(hello).is_some_and(|mut list| {
        while let Some((&len, rest)) = list.split_first() {
            let Some(name) = rest.get(..usize::from(len)) else {
                return false;
            };
            if matches!(name, b"h2" | b"http/1.1" | b"http/1.0") {
                return true;
            }
            list = &rest[usize::from(len)..];
        }
        false
    })
}

/// The ALPN extension's protocol list.
fn alpn(hello: &[u8]) -> Option<&[u8]> {
    let mut at = 34; // version, random
    at += 1 + usize::from(*hello.get(at)?); // session id
    at += 2 + be16(hello, at)?; // cipher suites
    at += 1 + usize::from(*hello.get(at)?); // compression
    let end = at + 2 + be16(hello, at)?;
    let extensions = hello.get(at + 2..end)?;
    let mut at = 0;
    loop {
        let kind = be16(extensions, at)?;
        let len = be16(extensions, at + 2)?;
        let data = extensions.get(at + 4..at + 4 + len)?;
        if kind == 16 {
            return data.get(2..2 + be16(data, 0)?);
        }
        at += 4 + len;
    }
}

/// Recognize a client's first datagram. Only structure decides, never the port.
pub fn udp_app_protocol(datagram: &[u8]) -> Option<AppProtocol> {
    if is_quic_initial(datagram) {
        Some(AppProtocol::Quic)
    } else if is_dns_query(datagram) {
        Some(AppProtocol::Dns)
    } else {
        None
    }
}

fn quic_varint(buf: &[u8], at: &mut usize) -> Option<usize> {
    let first = *buf.get(*at)?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &b in buf.get(*at + 1..*at + len)? {
        value = value << 8 | u64::from(b);
    }
    *at += len;
    usize::try_from(value).ok()
}

/// The unprotected header of a client Initial, padded as RFC 9000 §14.1 demands.
fn is_quic_initial(buf: &[u8]) -> bool {
    if buf.len() < 1200 || buf[0] & 0xc0 != 0xc0 {
        return false;
    }
    let initial = match u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) {
        1 | 0xff00_001d..=0xff00_0022 => 0,
        0x6b33_43cf => 1,
        _ => return false,
    };
    if buf[0] >> 4 & 3 != initial {
        return false;
    }
    let mut at = 5;
    for _ in 0..2 {
        let Some(&len) = buf.get(at).filter(|&&len| len <= 20) else {
            return false;
        };
        at += 1 + usize::from(len);
    }
    let Some(token) = quic_varint(buf, &mut at) else {
        return false;
    };
    at = at.saturating_add(token);
    quic_varint(buf, &mut at)
        .is_some_and(|len| len >= 20 && at.checked_add(len).is_some_and(|end| end <= buf.len()))
}

/// One well-formed question and at most an EDNS record, with nothing left over.
fn is_dns_query(buf: &[u8]) -> bool {
    // QR, opcode, AA, TC, RA, Z and RCODE are all zero in a standard query.
    if buf.len() < 17 || buf[2] & 0xfe != 0 || buf[3] & 0xcf != 0 {
        return false;
    }
    if buf[4..10] != [0, 1, 0, 0, 0, 0] || buf[10] != 0 || buf[11] > 1 {
        return false;
    }
    let mut at = 12;
    loop {
        match buf.get(at) {
            Some(0) => break,
            Some(&len) if len <= 63 && at + usize::from(len) < 12 + 255 => {
                at += 1 + usize::from(len);
            }
            _ => return false,
        }
    }
    let class = be16(buf, at + 3);
    if be16(buf, at + 1).is_none_or(|kind| kind == 0) || !matches!(class, Some(1 | 255)) {
        return false;
    }
    at += 5;
    if buf[11] == 0 {
        return at == buf.len();
    }
    buf.get(at) == Some(&0)
        && be16(buf, at + 1) == Some(41)
        && be16(buf, at + 9).is_some_and(|len| at + 11 + len == buf.len())
}

/// A client stream that recognizes its application protocol from the bytes the
/// relay reads anyway. It never reads ahead, delays, or alters them, and drops its
/// copy as soon as the protocol is settled.
pub struct ObservedStream<S> {
    inner: S,
    /// `None` once settled.
    seen: Option<Vec<u8>>,
    noted: Option<AppProtocol>,
}

impl<S> ObservedStream<S> {
    /// Must run inside the connection's [`ConnNotes`] scope, like every read.
    /// `prefix` is what was already taken from the client.
    pub fn new(inner: S, prefix: &[u8]) -> Self {
        let mut stream = Self {
            inner,
            seen: Some(Vec::new()),
            noted: None,
        };
        stream.observe(prefix);
        stream
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn settled(&self) -> bool {
        self.seen.is_none()
    }

    /// Take `bytes` as the client's next ones.
    pub fn observe(&mut self, bytes: &[u8]) {
        let Some(seen) = self.seen.as_mut().filter(|_| !bytes.is_empty()) else {
            return;
        };
        let room = PROBE_CAP - seen.len();
        seen.extend_from_slice(&bytes[..bytes.len().min(room)]);
        let (found, settled) = match probe_tcp(seen) {
            Probe::Found(protocol) => (Some(protocol), true),
            Probe::More(protocol) => (protocol, seen.len() >= PROBE_CAP),
            Probe::Other => (None, true),
        };
        if settled {
            self.seen = None;
        }
        if let Some(protocol) = found.filter(|_| found != self.noted) {
            self.noted = found;
            conn_note!(Connection, "{APP_PROTOCOL}{protocol}");
        }
    }
}

impl fmt::Display for AppProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if this.seen.is_some() && matches!(polled, Poll::Ready(Ok(()))) {
            this.observe(&buf.filled()[before..]);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
