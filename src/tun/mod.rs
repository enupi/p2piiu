//! Virtual TUN network interface abstraction and NetBSD `tun(4)` packet framing helpers.

use std::io;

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
}
