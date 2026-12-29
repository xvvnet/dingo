//! Shared test helpers: raw IPv4/IPv6 UDP/TCP packet builders and parsers used
//! to drive the real lwIP stack without opening a TUN device.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Engines replace meow's process-wide resolver / socket hooks and lwIP's
/// process-global PCB lists, so every test that starts one serializes here.
pub(crate) static ENGINE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The one meow home directory every test in this binary shares:
/// `meow_common::set_home_dir` is first-write-wins for the whole process, so
/// tests cannot each pick their own. Created once, private to this run.
pub(crate) fn test_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "dingo-engine-test-home-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create shared test home");
        meow_common::set_home_dir(dir.clone());
        assert_eq!(
            meow_common::resolved_home_dir(),
            dir,
            "test home must win set_home_dir"
        );
        dir
    })
}

pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    checksum_fold(checksum_add(0, data))
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    sum
}

fn checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = checksum_add(sum, &s.octets());
            sum = checksum_add(sum, &d.octets());
            sum += u32::from(proto);
            sum += len as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = checksum_add(sum, &s.octets());
            sum = checksum_add(sum, &d.octets());
            sum += len as u32;
            sum += u32::from(proto);
        }
        _ => panic!("mixed address families"),
    }
    sum
}

fn ip_header(src: IpAddr, dst: IpAddr, proto: u8, l4_len: usize) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = (20 + l4_len) as u16;
            let mut h = vec![0u8; 20];
            h[0] = 0x45;
            h[2..4].copy_from_slice(&total.to_be_bytes());
            h[8] = 64;
            h[9] = proto;
            h[12..16].copy_from_slice(&s.octets());
            h[16..20].copy_from_slice(&d.octets());
            let csum = internet_checksum(&h);
            h[10..12].copy_from_slice(&csum.to_be_bytes());
            h
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut h = vec![0u8; 40];
            h[0] = 0x60;
            h[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            h[6] = proto;
            h[7] = 64;
            h[8..24].copy_from_slice(&s.octets());
            h[24..40].copy_from_slice(&d.octets());
            h
        }
        _ => panic!("mixed address families"),
    }
}

/// Build a complete IPv4 or IPv6 UDP packet.
pub(crate) fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&src.port().to_be_bytes());
    udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let sum = pseudo_sum(src.ip(), dst.ip(), 17, udp_len);
    let csum = match checksum_fold(checksum_add(sum, &udp)) {
        0 => 0xffff,
        c => c,
    };
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    let mut pkt = ip_header(src.ip(), dst.ip(), 17, udp_len);
    pkt.extend_from_slice(&udp);
    pkt
}

pub(crate) fn build_ipv4_udp_packet(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_udp_packet(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src_ip)), src_port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(dst_ip)), dst_port),
        payload,
    )
}

pub(crate) fn build_ipv6_udp_packet(
    src_ip: [u8; 16],
    src_port: u16,
    dst_ip: [u8; 16],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_udp_packet(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_ip)), src_port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_ip)), dst_port),
        payload,
    )
}

pub(crate) const TCP_FIN: u8 = 0x01;
pub(crate) const TCP_SYN: u8 = 0x02;
pub(crate) const TCP_RST: u8 = 0x04;
pub(crate) const TCP_PSH: u8 = 0x08;
pub(crate) const TCP_ACK: u8 = 0x10;

/// Build a complete IPv4 or IPv6 TCP segment (no options, window 65535).
pub(crate) fn build_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let sum = pseudo_sum(src.ip(), dst.ip(), 6, tcp_len);
    let csum = checksum_fold(checksum_add(sum, &tcp));
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    let mut pkt = ip_header(src.ip(), dst.ip(), 6, tcp_len);
    pkt.extend_from_slice(&tcp);
    pkt
}

/// A parsed transport segment extracted from a raw IP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub proto: u8,
    /// TCP only.
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Parse an IPv4/IPv6 TCP or UDP packet (no extension headers).
pub(crate) fn parse_packet(pkt: &[u8]) -> Option<ParsedPacket> {
    let (src_ip, dst_ip, proto, l4) = match pkt.first()? >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            (IpAddr::V4(src), IpAddr::V4(dst), pkt[9], pkt.get(ihl..)?)
        }
        6 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(pkt.get(8..24)?);
            d.copy_from_slice(pkt.get(24..40)?);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                pkt[6],
                pkt.get(40..)?,
            )
        }
        _ => return None,
    };
    match proto {
        17 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            Some(ParsedPacket {
                src: SocketAddr::new(src_ip, sp),
                dst: SocketAddr::new(dst_ip, dp),
                proto,
                seq: 0,
                ack: 0,
                flags: 0,
                payload: l4.get(8..)?.to_vec(),
            })
        }
        6 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let off = usize::from(l4[12] >> 4) * 4;
            Some(ParsedPacket {
                src: SocketAddr::new(src_ip, sp),
                dst: SocketAddr::new(dst_ip, dp),
                proto,
                seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                ack: u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
                flags: l4[13],
                payload: l4.get(off..)?.to_vec(),
            })
        }
        _ => None,
    }
}

/// lwIP solicits IPv6 routers on its own process-wide timer, so this packet can turn
/// up in any test's TUN at any time.
pub(crate) fn is_router_solicitation(packet: &[u8]) -> bool {
    packet.len() > 40 && packet[0] >> 4 == 6 && packet[6] == 58 && packet[40] == 133
}
