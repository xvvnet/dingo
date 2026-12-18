//! Fixed Dingo TUN addressing, split-default routes, physical default-route
//! selection, and anti-loop destination filtering.
//!
//! Pure logic is kept platform-independent so every invariant is unit-tested
//! on macOS as well as Windows.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Fixed Windows Wintun adapter alias coordinated with `dingo-recovery`.
/// Never suffixed with `-1..4`.
pub const DINGO_ADAPTER_NAME: &str = "Dingo";

/// Conservative TUN MTU matching macOS `DingoIPC.h` and above the IPv6 floor
/// (RFC 8200 §5 requires >= 1280).
pub const DINGO_TUN_MTU: u16 = 1400;

/// Fixed IPv4 address assigned to the `"Dingo"` Wintun adapter (`198.18.0.1/30`).
/// RFC 2544 benchmarking space avoids collisions with Docker/WSL/Hyper-V
/// `172.16.0.0/12` bridges and RFC 1918 LAN subnets, and stays within the
/// reserved `.0..=.3` prefix of `198.18.0.1/16`.
pub const DINGO_TUN_IPV4: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 1), 30);

/// Deterministic in-TUN IPv4 DNS peer (`net + 2`), matching `dingo-recovery`.
pub const DINGO_TUN_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Fixed ULA IPv6 address assigned to `"Dingo"` when `ipv6: true` (`fd6d:6577::1/126`).
pub const DINGO_TUN_IPV6: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0xfd6d, 0x6577, 0, 0, 0, 0, 0, 1), 126);

/// Deterministic in-TUN IPv6 DNS peer (`net + 2`), matching `dingo-recovery`.
pub const DINGO_TUN_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd6d, 0x6577, 0, 0, 0, 0, 0, 2);

/// Active subnets assigned to the `"Dingo"` TUN device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunNets {
    pub v4: Ipv4Net,
    pub v6: Option<Ipv6Net>,
}

impl TunNets {
    pub const fn new(ipv6: bool) -> Self {
        Self {
            v4: DINGO_TUN_IPV4,
            v6: if ipv6 { Some(DINGO_TUN_IPV6) } else { None },
        }
    }
}

/// IPv4 split-default routes covering all IPv4 without modifying the physical
/// `0.0.0.0/0` default route.
pub fn ipv4_split_routes() -> [IpNet; 2] {
    [
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 1)),
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(128, 0, 0, 0), 1)),
    ]
}

/// IPv6 split-default routes installed only when `ipv6: true`.
pub fn ipv6_split_routes() -> [IpNet; 2] {
    [
        IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 1)),
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
            1,
        )),
    ]
}

/// Complete split-default route list for `"Dingo"` given `ipv6`.
pub fn split_default_routes(ipv6: bool) -> Vec<IpNet> {
    let mut routes = Vec::with_capacity(if ipv6 { 4 } else { 2 });
    routes.extend(ipv4_split_routes());
    if ipv6 {
        routes.extend(ipv6_split_routes());
    }
    routes
}

/// True when relaying a non-DNS UDP datagram to `dst` would loop back into
/// `"Dingo"` or amplify link-local broadcasts/multicasts (e.g. Windows NetBIOS
/// broadcast to `198.18.0.3:137`, mDNS `224.0.0.251`, SSDP, LLMNR).
///
/// In-TUN DNS hijack (`dst.port() == 53`) MUST run *before* this check so
/// queries addressed to `198.18.0.2:53` / `fd6d:6577::2:53` are answered.
pub fn is_looping_dst(dst: IpAddr, tun_net: TunNets) -> bool {
    match dst {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast() || tun_net.v4.contains(&v4),
        IpAddr::V6(v6) => v6.is_multicast() || tun_net.v6.is_some_and(|n| n.contains(&v6)),
    }
}

/// Routing-table entry projected to the fields needed for physical default
/// interface selection (unit-testable across all host OSes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRouteCandidate {
    pub destination: IpAddr,
    pub prefix: u8,
    pub if_name: Option<String>,
    /// Effective Windows metric (`route_metric + interface_metric_v4`), lower wins.
    pub metric: u32,
}

/// Pick the best physical IPv4 default-route (`0.0.0.0/0`) interface alias for
/// `meow_common::install_outbound_interface`.
///
/// - Requires prefix `/0` so `"Dingo"`'s own `0.0.0.0/1` split default is
///   always skipped during reload or unclean-shutdown recovery.
/// - Explicitly excludes `"Dingo"` (case-insensitive) and loopback adapters so
///   outbound sockets can never bind back to our own TUN or loopback.
/// - Picks the lowest effective metric (`route_metric + interface_metric`),
///   keeping table order on ties.
pub fn pick_physical_default_interface(
    routes: impl IntoIterator<Item = DefaultRouteCandidate>,
) -> Option<String> {
    routes
        .into_iter()
        .filter(|r| r.prefix == 0 && r.destination == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .filter_map(|r| {
            let name = r.if_name?;
            let trimmed = name.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case(DINGO_ADAPTER_NAME)
                || trimmed.to_ascii_lowercase().starts_with("loopback")
            {
                return None;
            }
            Some((r.metric, trimmed.to_string()))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(cidr: &str, name: Option<&str>, metric: u32) -> DefaultRouteCandidate {
        let net: IpNet = cidr.parse().unwrap();
        DefaultRouteCandidate {
            destination: net.addr(),
            prefix: net.prefix_len(),
            if_name: name.map(str::to_string),
            metric,
        }
    }

    #[test]
    fn split_routes_match_ipv6_toggle() {
        let v4_only = split_default_routes(false);
        assert_eq!(
            v4_only,
            vec![
                "0.0.0.0/1".parse::<IpNet>().unwrap(),
                "128.0.0.0/1".parse::<IpNet>().unwrap(),
            ]
        );

        let dual = split_default_routes(true);
        assert_eq!(
            dual,
            vec![
                "0.0.0.0/1".parse::<IpNet>().unwrap(),
                "128.0.0.0/1".parse::<IpNet>().unwrap(),
                "::/1".parse::<IpNet>().unwrap(),
                "8000::/1".parse::<IpNet>().unwrap(),
            ]
        );
    }

    #[test]
    fn picks_lowest_metric_physical_interface_skipping_dingo_and_split_routes() {
        let table = [
            cand("0.0.0.0/1", Some("Dingo"), 0),
            cand("128.0.0.0/1", Some("Dingo"), 0),
            cand("0.0.0.0/0", Some("Dingo"), 1),
            cand("0.0.0.0/0", Some("dingo"), 1),
            cand("0.0.0.0/0", Some("Loopback Pseudo-Interface 1"), 1),
            cand("0.0.0.0/0", Some("Wi-Fi"), 35),
            cand("0.0.0.0/0", Some("Ethernet"), 25),
            cand("::/0", Some("Ethernet 2"), 5),
        ];
        assert_eq!(
            pick_physical_default_interface(table).as_deref(),
            Some("Ethernet")
        );

        let split_only = [
            cand("0.0.0.0/1", Some("Dingo"), 0),
            cand("128.0.0.0/1", Some("Dingo"), 0),
        ];
        assert_eq!(pick_physical_default_interface(split_only), None);

        let nameless = [cand("0.0.0.0/0", None, 1)];
        assert_eq!(pick_physical_default_interface(nameless), None);
    }

    #[test]
    fn looping_dst_drops_tun_subnet_broadcast_and_multicast() {
        let v4_net = TunNets::new(false);
        assert!(is_looping_dst("198.18.0.1".parse().unwrap(), v4_net));
        assert!(is_looping_dst("198.18.0.2".parse().unwrap(), v4_net));
        assert!(is_looping_dst("198.18.0.3".parse().unwrap(), v4_net));
        assert!(is_looping_dst("255.255.255.255".parse().unwrap(), v4_net));
        assert!(is_looping_dst("224.0.0.251".parse().unwrap(), v4_net));
        assert!(is_looping_dst("ff02::fb".parse().unwrap(), v4_net));
        assert!(!is_looping_dst("198.18.0.4".parse().unwrap(), v4_net));
        assert!(!is_looping_dst("28.0.0.4".parse().unwrap(), v4_net));
        assert!(!is_looping_dst("1.1.1.1".parse().unwrap(), v4_net));
        assert!(!is_looping_dst("fd6d:6577::2".parse().unwrap(), v4_net));

        let dual = TunNets::new(true);
        assert!(is_looping_dst("fd6d:6577::1".parse().unwrap(), dual));
        assert!(is_looping_dst("fd6d:6577::2".parse().unwrap(), dual));
        assert!(is_looping_dst("fd6d:6577::3".parse().unwrap(), dual));
        assert!(!is_looping_dst("fd6d:6577::4".parse().unwrap(), dual));
        assert!(!is_looping_dst("2606:4700:4700::1111".parse().unwrap(), dual));
    }
}
