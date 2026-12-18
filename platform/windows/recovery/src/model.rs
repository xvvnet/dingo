use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub const JOURNAL_VERSION: u32 = 1;
pub const JOURNAL_OWNER: &str = "dingo";
pub const DINGO_ADAPTER_ALIAS: &str = "Dingo";
pub const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// Wintun registers `*IfType = 53` (`IF_TYPE_PROP_VIRTUAL`) on Windows.
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
/// Fixed IPv4 address/prefix assigned to the `Dingo` Wintun adapter by `dingo-engine`.
pub const DINGO_TUN_IPV4: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 1), 30);
/// Fixed optional IPv6 address/prefix assigned to the `Dingo` Wintun adapter when `ipv6: true`.
pub const DINGO_TUN_IPV6: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfd6d, 0x6577, 0, 0, 0, 0, 0, 1), 126);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }
}

/// Static vs DHCP DNS configuration for a single interface and address family.
///
/// An absent or empty registry `NameServer` value represents `Dhcp` (automatic
/// DNS via DHCP/DHCPv6/RDNSS). `DhcpNameServer` is intentionally never captured
/// or written so we never pin transient DHCP resolvers as static.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsConfig {
    Dhcp,
    Static { servers: Vec<String> },
}

impl DnsConfig {
    pub fn parse_registry(raw: &str) -> Self {
        let servers: Vec<String> = raw
            .split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if servers.is_empty() {
            Self::Dhcp
        } else {
            Self::Static { servers }
        }
    }

    pub fn format_nameserver(&self) -> String {
        match self {
            Self::Dhcp => String::new(),
            Self::Static { servers } => servers.join(","),
        }
    }

    pub fn static_single(addr: IpAddr) -> Self {
        Self::Static {
            servers: vec![addr.to_string()],
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Dhcp => true,
            Self::Static { servers } => {
                !servers.is_empty()
                    && servers.iter().all(|s| {
                        !s.is_empty() && !s.contains('\0') && s.parse::<IpAddr>().is_ok()
                    })
            }
        }
    }
}

/// Compare two DNS configurations for semantic equivalence, normalizing IP
/// string formatting (case, IPv6 compression, whitespace).
pub fn dns_configs_equivalent(a: &DnsConfig, b: &DnsConfig) -> bool {
    match (a, b) {
        (DnsConfig::Dhcp, DnsConfig::Dhcp) => true,
        (DnsConfig::Static { servers: sa }, DnsConfig::Static { servers: sb }) => {
            if sa.len() != sb.len() {
                return false;
            }
            sa.iter().zip(sb.iter()).all(|(x, y)| {
                let xt = x.trim();
                let yt = y.trim();
                match (xt.parse::<IpAddr>(), yt.parse::<IpAddr>()) {
                    (Ok(ix), Ok(iy)) => ix == iy,
                    _ => xt.eq_ignore_ascii_case(yt),
                }
            })
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRef {
    pub guid: String,
    pub luid: u64,
    pub alias: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub interface_guid: String,
    pub interface_luid: u64,
    pub alias: String,
    pub family: AddressFamily,
    pub original: DnsConfig,
    pub applied: DnsConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceMetric {
    pub use_automatic: bool,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricRecord {
    pub interface_guid: String,
    pub interface_luid: u64,
    pub alias: String,
    pub family: AddressFamily,
    pub original_automatic: bool,
    pub original_metric: u32,
    pub applied_metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub interface_guid: String,
    pub interface_luid: u64,
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteRecord {
    #[serde(default)]
    pub interface_guid: String,
    pub interface_luid: u64,
    pub destination: String,
    pub prefix_len: u8,
    pub next_hop: String,
}

impl RouteRecord {
    pub fn from_entry(entry: &RouteEntry, interface_guid: &str) -> Self {
        Self {
            interface_guid: canonical_guid(interface_guid)
                .unwrap_or_else(|| interface_guid.to_string()),
            interface_luid: entry.interface_luid,
            destination: entry.destination.to_string(),
            prefix_len: entry.prefix_len,
            next_hop: entry.next_hop.to_string(),
        }
    }

    pub fn key(&self) -> Option<RouteKey> {
        Some(RouteKey {
            interface_guid: canonical_guid(&self.interface_guid)?,
            interface_luid: self.interface_luid,
            destination: self.destination.parse::<IpAddr>().ok()?,
            prefix_len: self.prefix_len,
            next_hop: self.next_hop.parse::<IpAddr>().ok()?,
        })
    }

    pub fn matches_entry(&self, entry: &RouteEntry) -> bool {
        if self.interface_luid != entry.interface_luid || self.prefix_len != entry.prefix_len {
            return false;
        }
        let Ok(dest) = self.destination.parse::<IpAddr>() else {
            return false;
        };
        let Ok(hop) = self.next_hop.parse::<IpAddr>() else {
            return false;
        };
        dest == entry.destination && hop == entry.next_hop
    }

    pub fn family(&self) -> Option<AddressFamily> {
        match self.destination.parse::<IpAddr>().ok()? {
            IpAddr::V4(_) => Some(AddressFamily::Ipv4),
            IpAddr::V6(_) => Some(AddressFamily::Ipv6),
        }
    }

    pub fn is_valid(&self) -> bool {
        if canonical_guid(&self.interface_guid).is_none() {
            return false;
        }
        let Ok(dest) = self.destination.parse::<IpAddr>() else {
            return false;
        };
        let Ok(hop) = self.next_hop.parse::<IpAddr>() else {
            return false;
        };
        match (dest, hop) {
            (IpAddr::V4(_), IpAddr::V4(_)) => self.prefix_len <= 32,
            (IpAddr::V6(_), IpAddr::V6(_)) => self.prefix_len <= 128,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub version: u32,
    pub owner: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub session_pid: u32,
    pub dingo_adapter: Option<AdapterRef>,
    /// Snapshot of all adapters present when `prepare()` ran, used to prove
    /// whether a `Dingo` TUN adapter was newly created during this session if
    /// the process crashes between `prepare()` and `connected()`.
    #[serde(default)]
    pub baseline_adapters: Option<Vec<AdapterRef>>,
    #[serde(default)]
    pub baseline_dingo_routes: Vec<RouteRecord>,
    #[serde(default)]
    pub dns_records: Vec<DnsRecord>,
    #[serde(default)]
    pub metric_records: Vec<MetricRecord>,
    #[serde(default)]
    pub route_records: Vec<RouteRecord>,
}

impl Journal {
    pub fn new(now_ms: u64, pid: u32) -> Self {
        Self {
            version: JOURNAL_VERSION,
            owner: JOURNAL_OWNER.to_string(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            session_pid: pid,
            dingo_adapter: None,
            baseline_adapters: None,
            baseline_dingo_routes: Vec::new(),
            dns_records: Vec::new(),
            metric_records: Vec::new(),
            route_records: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != JOURNAL_VERSION {
            return Err(format!("unsupported journal version: {}", self.version));
        }
        if self.owner != JOURNAL_OWNER {
            return Err(format!("unexpected journal owner: {}", self.owner));
        }
        if let Some(ref adapter) = self.dingo_adapter {
            if canonical_guid(&adapter.guid).is_none() || adapter.alias.contains('\0') {
                return Err("invalid dingo_adapter entry in journal".to_string());
            }
        }
        if let Some(ref adapters) = self.baseline_adapters {
            for adapter in adapters {
                if canonical_guid(&adapter.guid).is_none() || adapter.alias.contains('\0') {
                    return Err("invalid baseline_adapters entry in journal".to_string());
                }
            }
        }
        for rec in &self.dns_records {
            if canonical_guid(&rec.interface_guid).is_none()
                || rec.alias.contains('\0')
                || !rec.applied.is_valid()
            {
                return Err("invalid dns_record entry in journal".to_string());
            }
            // Allow Dhcp or non-NUL strings in original so weird pre-existing
            // registry values cannot block recovery.
            if let DnsConfig::Static { ref servers } = rec.original {
                if servers.iter().any(|s| s.is_empty() || s.contains('\0')) {
                    return Err("invalid original DNS server in journal".to_string());
                }
            }
        }
        for rec in &self.metric_records {
            if canonical_guid(&rec.interface_guid).is_none() || rec.alias.contains('\0') {
                return Err("invalid metric_record entry in journal".to_string());
            }
        }
        for rec in self
            .baseline_dingo_routes
            .iter()
            .chain(self.route_records.iter())
        {
            if !rec.is_valid() {
                return Err("invalid route_record entry in journal".to_string());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub guid: String,
    pub luid: u64,
    pub alias: String,
    pub if_type: u32,
    pub oper_up: bool,
    pub ipv4_addrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_addrs: Vec<(Ipv6Addr, u8)>,
}

impl AdapterInfo {
    pub fn has_dingo_alias(&self) -> bool {
        self.alias.eq_ignore_ascii_case(DINGO_ADAPTER_ALIAS)
    }

    /// Returns true only if this adapter matches the exact Dingo Wintun TUN
    /// contract (`alias == "Dingo"`, `IF_TYPE_PROP_VIRTUAL` (53), fixed IPv4
    /// `198.18.0.1/30` with no foreign non-link-local IPv4, and optional fixed
    /// IPv6 `fd6d:6577::1/126` with no foreign non-link-local IPv6).
    pub fn is_dingo_tun(&self) -> bool {
        self.has_dingo_alias()
            && self.if_type == IF_TYPE_PROP_VIRTUAL
            && self.ipv4_addrs.contains(&DINGO_TUN_IPV4)
            && self
                .ipv4_addrs
                .iter()
                .all(|&(ip, prefix)| (ip, prefix) == DINGO_TUN_IPV4 || ip.is_link_local())
            && self
                .ipv6_addrs
                .iter()
                .all(|&(ip, prefix)| ip.is_unicast_link_local() || (ip, prefix) == DINGO_TUN_IPV6)
    }

    pub fn is_loopback(&self) -> bool {
        self.if_type == IF_TYPE_SOFTWARE_LOOPBACK
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub interface_luid: u64,
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: IpAddr,
    pub metric: u32,
    pub is_loopback: bool,
    pub is_local_or_auto: bool,
}

/// Compare two Windows interface GUID strings after canonical normalization.
pub fn guids_equal(a: &str, b: &str) -> bool {
    match (canonical_guid(a), canonical_guid(b)) {
        (Some(ca), Some(cb)) => ca == cb,
        _ => false,
    }
}

/// Normalize a Windows interface GUID to `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
pub fn canonical_guid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let bytes = inner.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(i, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

pub fn is_split_default_route(dest: IpAddr, prefix_len: u8) -> bool {
    if prefix_len != 1 {
        return false;
    }
    match dest {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(0, 0, 0, 0) || v4 == Ipv4Addr::new(128, 0, 0, 0),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::UNSPECIFIED || v6 == Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)
        }
    }
}

pub fn is_default_route(dest: IpAddr, prefix_len: u8, family: AddressFamily) -> bool {
    prefix_len == 0
        && match (dest, family) {
            (IpAddr::V4(v4), AddressFamily::Ipv4) => v4.is_unspecified(),
            (IpAddr::V6(v6), AddressFamily::Ipv6) => v6.is_unspecified(),
            _ => false,
        }
}

/// Derive the in-TUN peer IPv4 DNS address from the Dingo adapter's assigned
/// unicast address (e.g. `172.19.0.1/30` -> `172.19.0.2`).
///
/// The returned address is always inside the TUN's subnet and distinct from the
/// adapter's own IP, network address, and broadcast address so Windows routes
/// UDP/53 packets into Wintun for `dns-hijack` instead of keeping them local.
pub fn derive_tun_dns_v4(addrs: &[(Ipv4Addr, u8)]) -> Option<Ipv4Addr> {
    for &(addr, prefix_len) in addrs {
        if prefix_len > 30
            || addr.is_loopback()
            || addr.is_link_local()
            || addr.is_unspecified()
            || addr.is_multicast()
            || addr.is_broadcast()
        {
            continue;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let ip = u32::from(addr);
        let net = ip & mask;
        let broadcast = net | !mask;
        let first_host = net.wrapping_add(1);
        let second_host = net.wrapping_add(2);
        let candidate = if ip == first_host {
            second_host
        } else {
            first_host
        };
        if candidate != ip && candidate > net && candidate < broadcast {
            return Some(Ipv4Addr::from(candidate));
        }
    }
    None
}

/// Derive the in-TUN peer IPv6 DNS address from the Dingo adapter's assigned
/// non-link-local unicast address (e.g. `fd6d:6577::1/64` -> `fd6d:6577::2`).
pub fn derive_tun_dns_v6(addrs: &[(Ipv6Addr, u8)]) -> Option<Ipv6Addr> {
    for &(addr, prefix_len) in addrs {
        if prefix_len > 126
            || addr.is_loopback()
            || addr.is_unicast_link_local()
            || addr.is_unspecified()
            || addr.is_multicast()
        {
            continue;
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        };
        let ip = u128::from(addr);
        let net = ip & mask;
        let first_host = net.wrapping_add(1);
        let second_host = net.wrapping_add(2);
        let candidate = if ip == first_host {
            second_host
        } else {
            first_host
        };
        if candidate != ip && (candidate & mask) == net {
            return Some(Ipv6Addr::from(candidate));
        }
    }
    None
}

/// Select the single best-metric active, non-loopback, non-Dingo adapter
/// carrying a `/0` default route for `family`.
pub fn pick_primary_default_adapter<'a, F>(
    adapters: &'a [AdapterInfo],
    routes: &[RouteEntry],
    family: AddressFamily,
    dingo_luid: u64,
    mut interface_metric: F,
) -> Option<&'a AdapterInfo>
where
    F: FnMut(u64) -> u32,
{
    let mut best: Option<(u64, &'a AdapterInfo)> = None;
    for route in routes {
        if route.interface_luid == dingo_luid
            || route.is_loopback
            || !is_default_route(route.destination, route.prefix_len, family)
        {
            continue;
        }
        let Some(adapter) = adapters.iter().find(|a| a.luid == route.interface_luid) else {
            continue;
        };
        if adapter.is_dingo_tun() || adapter.is_loopback() || !adapter.oper_up {
            continue;
        }
        let effective = u64::from(route.metric) + u64::from(interface_metric(adapter.luid));
        match best {
            Some((best_metric, _)) if effective >= best_metric => {}
            _ => best = Some((effective, adapter)),
        }
    }
    best.map(|(_, a)| a)
}
