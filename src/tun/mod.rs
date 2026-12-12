//! Virtual TUN network interface abstraction and NetBSD `tun(4)` packet framing helpers.

use std::io;
use std::net::Ipv4Addr;

#[cfg(target_os = "netbsd")]
mod netbsd;
#[cfg(not(target_os = "netbsd"))]
mod stub;

#[cfg(target_os = "netbsd")]
#[allow(unused_imports)]
pub use netbsd::TunDevice;
#[cfg(not(target_os = "netbsd"))]
#[allow(unused_imports)]
pub use stub::TunDevice;

/// NetBSD `<sys/socket.h>` address family numbers used in `TUNSIFHEAD` 4-byte headers.
pub const NETBSD_AF_INET: u32 = 2;
pub const NETBSD_AF_INET6: u32 = 24;

/// Size in bytes of the network-byte-order address family header in `TUNSIFHEAD` mode.
pub const AF_HEADER_LEN: usize = 4;

/// Framing mode for NetBSD `tun(4)` devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunMode {
    /// Multi-AF mode (`TUNSIFHEAD = 1`): every packet is prefixed with a 4-byte
    /// big-endian address family (`AF_INET` / `AF_INET6`). Supports IPv4 and IPv6.
    #[default]
    IfHead,
    /// Default raw IPv4 mode (`TUNSLMODE = 0`, `TUNSIFHEAD = 0`): no prefix header.
    Raw,
}

impl TunMode {
    /// Parses a configuration string (`"ifhead"` or `"raw"`).
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ifhead" | "multi_af" | "af" => Ok(Self::IfHead),
            "raw" | "ipv4" => Ok(Self::Raw),
            other => Err(format!(
                "invalid tun_mode '{other}': expected 'ifhead' or 'raw'"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IfHead => "ifhead",
            Self::Raw => "raw",
        }
    }
}

/// IP protocol version extracted from the first nibble of an IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

/// Parsed NetBSD `tun(4)` IPv4 interface configuration derived from `p2piiu.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunInterfacePlan {
    pub ifname: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub prefix_len: u8,
    pub subnet_cidr: String,
    pub mtu: u16,
}

impl TunInterfacePlan {
    /// Builds an IPv4 NetBSD `tun(4)` configuration plan from `tun_device`, `interface.address`,
    /// `peer.allowed_ips`, and `mtu`.
    pub fn build(
        tun_device: &str,
        address_cidr: &str,
        peer_allowed_ips: &[String],
        mtu: u16,
    ) -> Result<Self, String> {
        let ifname = extract_tun_ifname(tun_device)?;
        let (local_ip, prefix_len) = parse_ipv4_cidr(address_cidr)?;
        let mask_u32 = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let netmask = Ipv4Addr::from(mask_u32);
        let network = Ipv4Addr::from(u32::from(local_ip) & mask_u32);

        let peer_ip = first_ipv4_peer(peer_allowed_ips, local_ip)
            .unwrap_or_else(|| fallback_peer_ip(local_ip, network));

        Ok(Self {
            ifname,
            local_ip,
            peer_ip,
            netmask,
            prefix_len,
            subnet_cidr: format!("{network}/{prefix_len}"),
            mtu,
        })
    }
}

fn extract_tun_ifname(device_path: &str) -> Result<String, String> {
    let trimmed = device_path.trim();
    let name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "cannot derive TUN interface name from device path '{device_path}'"
        ));
    }
    Ok(name.to_owned())
}

fn parse_ipv4_cidr(input: &str) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = input.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
        format!("interface.address '{trimmed}' must be in IPv4 CIDR form (e.g. 10.0.0.2/24)")
    })?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|e| format!("interface.address '{trimmed}' is not a valid IPv4 address: {e}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| format!("interface.address '{trimmed}' has invalid prefix length: {e}"))?;
    if prefix > 32 {
        return Err(format!(
            "interface.address '{trimmed}' has IPv4 prefix /{prefix} > 32"
        ));
    }
    Ok((ip, prefix))
}

fn first_ipv4_peer(allowed_ips: &[String], local_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    for raw in allowed_ips {
        let ip_part = raw.trim().split('/').next()?;
        if let Ok(ip) = ip_part.parse::<Ipv4Addr>()
            && !ip.is_unspecified()
            && ip != local_ip
        {
            return Some(ip);
        }
    }
    None
}

fn fallback_peer_ip(local_ip: Ipv4Addr, network: Ipv4Addr) -> Ipv4Addr {
    let candidate = Ipv4Addr::from(u32::from(network).saturating_add(1));
    if candidate != local_ip && !candidate.is_unspecified() {
        candidate
    } else {
        Ipv4Addr::from(u32::from(local_ip).saturating_add(1))
    }
}

/// Inspects the version nibble (`packet[0] >> 4`) and checks minimum IP header length.
pub fn ip_version(packet: &[u8]) -> Option<IpVersion> {
    let first = *packet.first()?;
    match first >> 4 {
        4 if packet.len() >= 20 => Some(IpVersion::V4),
        6 if packet.len() >= 40 => Some(IpVersion::V6),
        _ => None,
    }
}

/// Builds the 4-byte big-endian NetBSD `TUNSIFHEAD` address family header for a raw IP packet.
#[cfg_attr(not(target_os = "netbsd"), allow(dead_code))]
pub fn af_header_for_packet(packet: &[u8]) -> io::Result<[u8; AF_HEADER_LEN]> {
    let af = match ip_version(packet) {
        Some(IpVersion::V4) => NETBSD_AF_INET,
        Some(IpVersion::V6) => NETBSD_AF_INET6,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet is neither a valid IPv4 nor IPv6 packet",
            ));
        }
    };
    Ok(af.to_be_bytes())
}

/// Validates and strips a 4-byte big-endian NetBSD `TUNSIFHEAD` header from a read frame.
#[allow(dead_code)]
pub fn strip_af_header(frame: &[u8]) -> io::Result<(u32, &[u8])> {
    if frame.len() <= AF_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TUN frame too short ({} bytes)", frame.len()),
        ));
    }
    let header: [u8; AF_HEADER_LEN] = frame[..AF_HEADER_LEN]
        .try_into()
        .expect("slice length checked above");
    let af = u32::from_be_bytes(header);
    if af != NETBSD_AF_INET && af != NETBSD_AF_INET6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported NetBSD TUN address family: {af}"),
        ));
    }
    Ok((af, &frame[AF_HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4() -> [u8; 20] {
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[3] = 20;
        pkt
    }

    fn sample_ipv6() -> [u8; 40] {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x60;
        pkt
    }

    #[test]
    fn tun_mode_parse_roundtrip() {
        assert_eq!(TunMode::parse("ifhead").unwrap(), TunMode::IfHead);
        assert_eq!(TunMode::parse("RAW").unwrap(), TunMode::Raw);
        assert!(TunMode::parse("unknown").is_err());
        assert_eq!(TunMode::IfHead.as_str(), "ifhead");
        assert_eq!(TunMode::Raw.as_str(), "raw");
    }

    #[test]
    fn ip_version_detection() {
        assert_eq!(ip_version(&sample_ipv4()), Some(IpVersion::V4));
        assert_eq!(ip_version(&sample_ipv6()), Some(IpVersion::V6));
        assert_eq!(ip_version(&[0x45; 19]), None);
        assert_eq!(ip_version(&[0x60; 39]), None);
        assert_eq!(ip_version(&[]), None);
    }

    #[test]
    fn af_header_encode_and_strip_ipv4() {
        let ip = sample_ipv4();
        let hdr = af_header_for_packet(&ip).unwrap();
        assert_eq!(hdr, [0, 0, 0, 2]);

        let mut frame = Vec::with_capacity(AF_HEADER_LEN + ip.len());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(&ip);

        let (af, payload) = strip_af_header(&frame).unwrap();
        assert_eq!(af, NETBSD_AF_INET);
        assert_eq!(payload, &ip);
    }

    #[test]
    fn af_header_encode_and_strip_ipv6() {
        let ip = sample_ipv6();
        let hdr = af_header_for_packet(&ip).unwrap();
        assert_eq!(hdr, [0, 0, 0, 24]);

        let mut frame = Vec::with_capacity(AF_HEADER_LEN + ip.len());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(&ip);

        let (af, payload) = strip_af_header(&frame).unwrap();
        assert_eq!(af, NETBSD_AF_INET6);
        assert_eq!(payload, &ip);
    }

    #[test]
    fn strip_af_header_rejects_short_or_unknown_af() {
        assert!(strip_af_header(&[0, 0, 0, 2]).is_err());
        let mut bad = vec![0, 0, 0, 99];
        bad.extend_from_slice(&sample_ipv4());
        assert!(strip_af_header(&bad).is_err());
    }

    #[test]
    fn tun_interface_plan_builds_expected_params() {
        let plan = TunInterfacePlan::build(
            "/dev/tun0",
            "10.0.0.2/24",
            &["10.0.0.1/32".to_owned()],
            1420,
        )
        .unwrap();
        assert_eq!(plan.ifname, "tun0");
        assert_eq!(plan.local_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(plan.peer_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(plan.netmask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(plan.prefix_len, 24);
        assert_eq!(plan.subnet_cidr, "10.0.0.0/24");
        assert_eq!(plan.mtu, 1420);
    }

    #[test]
    fn tun_interface_plan_uses_fallback_peer_for_wildcard_allowed_ip() {
        let plan =
            TunInterfacePlan::build("/dev/tun0", "10.0.0.2/24", &["0.0.0.0/0".to_owned()], 1420)
                .unwrap();
        assert_eq!(plan.peer_ip, Ipv4Addr::new(10, 0, 0, 1));
    }
}
