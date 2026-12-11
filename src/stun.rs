//! Pure-Rust RFC 5389 STUN client and UDP hole-punching utilities.
//!
//! Designed to share a single `std::net::UdpSocket` with WireGuard traffic so that
//! the NAT mapping discovered via STUN is the exact mapping used for P2P packets.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};

/// RFC 5389 fixed STUN header length in bytes.
pub const STUN_HEADER_LEN: usize = 20;

/// RFC 5389 fixed magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

const MSG_TYPE_BINDING_REQUEST: u16 = 0x0001;
const MSG_TYPE_BINDING_SUCCESS: u16 = 0x0101;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// Default public STUN servers tried in order if none are specified.
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun.cloudflare.com:3478",
];

/// Payload sent for UDP hole-punching probes.
/// Starts with byte `0x00`, which is outside WireGuard's message type range (`1..=4`),
/// so WireGuard peers cleanly ignore it while NATs still create/refresh the UDP mapping.
const HOLE_PUNCH_PAYLOAD: &[u8] = b"\x00P2PIIU-PUNCH";

/// A 12-byte RFC 5389 STUN transaction identifier.
pub type TransactionId = [u8; 12];

/// Tracks an in-flight STUN Binding Request for asynchronous matching inside an event loop.
#[derive(Debug, Clone, Copy)]
pub struct PendingStunRequest {
    pub tx_id: TransactionId,
    #[cfg_attr(not(target_os = "netbsd"), allow(dead_code))]
    pub sent_at: Instant,
}

/// Generates a cryptographically random 12-byte STUN transaction ID.
pub fn random_transaction_id() -> TransactionId {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    tx_id
}

/// Builds a 20-byte RFC 5389 STUN Binding Request packet with the given transaction ID.
pub fn build_binding_request(tx_id: &TransactionId) -> [u8; STUN_HEADER_LEN] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&MSG_TYPE_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // message length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

/// Fast check for whether an incoming UDP datagram looks like an RFC 5389 STUN message.
///
/// Per RFC 5389 Section 6, the most significant two bits are `00` and bytes `4..8` contain
/// the magic cookie `0x2112A442`. WireGuard packets start with `0x01..=0x04` followed by
/// reserved zero bytes `0x00, 0x00, 0x00`, so checking the magic cookie cleanly distinguishes
/// STUN responses from WireGuard datagrams on a shared UDP socket.
pub fn looks_like_stun_packet(packet: &[u8]) -> bool {
    packet.len() >= STUN_HEADER_LEN
        && (packet[0] & 0xC0) == 0
        && packet[4..8] == STUN_MAGIC_COOKIE.to_be_bytes()
}

/// Parses an RFC 5389 Binding Success Response and extracts the reflexive `SocketAddr`.
///
/// Prefers `XOR-MAPPED-ADDRESS` (`0x0020`) and falls back to `MAPPED-ADDRESS` (`0x0001`).
pub fn parse_binding_response(
    packet: &[u8],
    expected_tx_id: &TransactionId,
) -> io::Result<SocketAddr> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("STUN packet too short: {} bytes", packet.len()),
        ));
    }

    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != MSG_TYPE_BINDING_SUCCESS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected STUN message type: 0x{msg_type:04x}"),
        ));
    }

    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !msg_len.is_multiple_of(4) || STUN_HEADER_LEN + msg_len > packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid STUN message length {msg_len} for packet of {} bytes",
                packet.len()
            ),
        ));
    }

    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid STUN magic cookie: 0x{cookie:08x}"),
        ));
    }

    if &packet[8..20] != expected_tx_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "STUN transaction ID mismatch",
        ));
    }

    let mut offset = STUN_HEADER_LEN;
    let end = STUN_HEADER_LEN + msg_len;
    let mut mapped_fallback: Option<SocketAddr> = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;

        if offset + attr_len > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "STUN attribute length exceeds message bounds",
            ));
        }

        let value = &packet[offset..offset + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                return decode_address_attr(value, Some(expected_tx_id));
            }
            ATTR_MAPPED_ADDRESS if mapped_fallback.is_none() => {
                if let Ok(addr) = decode_address_attr(value, None) {
                    mapped_fallback = Some(addr);
                }
            }
            _ => {}
        }

        // RFC 5389 Section 15: attributes are padded to 4-byte boundaries.
        let padded_len = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded_len);
    }

    mapped_fallback.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "STUN response did not contain XOR-MAPPED-ADDRESS or MAPPED-ADDRESS",
        )
    })
}

fn decode_address_attr(value: &[u8], xor_tx_id: Option<&TransactionId>) -> io::Result<SocketAddr> {
    if value.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "STUN address attribute too short",
        ));
    }

    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let port = match xor_tx_id {
        Some(_) => raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16),
        None => raw_port,
    };

    match family {
        FAMILY_IPV4 => {
            if value.len() < 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "STUN IPv4 address attribute too short",
                ));
            }
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor_tx_id.is_some() {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_bytes[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if value.len() < 20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "STUN IPv6 address attribute too short",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if let Some(tx_id) = xor_tx_id {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_bytes[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported STUN address family: 0x{other:02x}"),
        )),
    }
}

/// Sends a single non-blocking STUN Binding Request on `socket` to the first resolved IPv4
/// (or IPv6 if matching) address of `server`, returning a `PendingStunRequest` for matching
/// responses inside the main event loop.
#[cfg_attr(not(target_os = "netbsd"), allow(dead_code))]
pub fn send_binding_request(
    socket: &UdpSocket,
    server: &str,
) -> io::Result<(PendingStunRequest, SocketAddr)> {
    let target = resolve_stun_server(socket, server)?;
    let tx_id = random_transaction_id();
    let req = build_binding_request(&tx_id);
    socket.send_to(&req, target)?;
    Ok((
        PendingStunRequest {
            tx_id,
            sent_at: Instant::now(),
        },
        target,
    ))
}

/// Performs a synchronous STUN Binding Request against a single server using the given `UdpSocket`.
///
/// Preserves the socket's previous read timeout. Any unrelated packets received while waiting
/// (e.g. stray datagrams) are skipped until a valid matching response arrives or `timeout` elapses.
pub fn query_stun_server(
    socket: &UdpSocket,
    server: &str,
    timeout: Duration,
) -> io::Result<SocketAddr> {
    let target = resolve_stun_server(socket, server)?;
    let tx_id = random_transaction_id();
    let req = build_binding_request(&tx_id);

    let prev_timeout = socket.read_timeout()?;
    let deadline = Instant::now() + timeout;

    let result = (|| {
        socket.send_to(&req, target)?;
        let mut buf = [0u8; 512];

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("STUN request to {server} ({target}) timed out"),
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let _ = socket.set_read_timeout(Some(remaining.min(Duration::from_millis(500))));

            match socket.recv_from(&mut buf) {
                Ok((n, _src)) => {
                    if let Ok(mapped) = parse_binding_response(&buf[..n], &tx_id) {
                        return Ok(mapped);
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("STUN request to {server} ({target}) timed out"),
                        ));
                    }
                    // Brief yield when socket is in non-blocking mode.
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    })();

    let _ = socket.set_read_timeout(prev_timeout);
    result
}

/// Queries STUN servers in order and returns the first discovered external `SocketAddr`
/// along with the server string that succeeded.
pub fn discover_external_addr<S: AsRef<str>>(
    socket: &UdpSocket,
    servers: &[S],
    timeout: Duration,
) -> io::Result<(SocketAddr, String)> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no STUN servers configured",
        ));
    }

    let mut last_err: Option<io::Error> = None;
    for server in servers {
        let server_str = server.as_ref();
        match query_stun_server(socket, server_str, timeout) {
            Ok(addr) => return Ok((addr, server_str.to_owned())),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("all STUN servers failed")))
}

/// Sends a burst of UDP hole-punching packets from the shared `UdpSocket` to `peer`.
///
/// Returns the number of packets successfully sent.
pub fn punch_hole(
    socket: &UdpSocket,
    peer: SocketAddr,
    count: usize,
    interval: Duration,
) -> io::Result<usize> {
    let mut sent = 0usize;
    for i in 0..count {
        match socket.send_to(HOLE_PUNCH_PAYLOAD, peer) {
            Ok(_) => sent += 1,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if i + 1 < count && !interval.is_zero() {
            std::thread::sleep(interval);
        }
    }
    Ok(sent)
}

fn resolve_stun_server(socket: &UdpSocket, server: &str) -> io::Result<SocketAddr> {
    let want_v4 = socket.local_addr().map(|a| a.is_ipv4()).unwrap_or(true);
    let addrs: Vec<SocketAddr> = server.to_socket_addrs()?.collect();
    if let Some(addr) = addrs.iter().copied().find(|a| a.is_ipv4() == want_v4) {
        return Ok(addr);
    }
    addrs.into_iter().next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("failed to resolve STUN server '{server}'"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_request_format() {
        let tx_id: TransactionId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(&tx_id);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&req[8..20], &tx_id);
        assert!(looks_like_stun_packet(&req));
    }

    #[test]
    fn parse_rfc5769_ipv4_xor_mapped_address() {
        // Based on RFC 5769 Section 2.2: 192.0.2.1:32853
        let tx_id: TransactionId = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let expected_port: u16 = 32853;
        let expected_ip = Ipv4Addr::new(192, 0, 2, 1);

        let x_port = expected_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip_octets = expected_ip.octets();
        let x_ip = [
            ip_octets[0] ^ cookie[0],
            ip_octets[1] ^ cookie[1],
            ip_octets[2] ^ cookie[2],
            ip_octets[3] ^ cookie[3],
        ];

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&MSG_TYPE_BINDING_SUCCESS.to_be_bytes());
        pkt.extend_from_slice(&12u16.to_be_bytes()); // attr header (4) + value (8)
        pkt.extend_from_slice(&cookie);
        pkt.extend_from_slice(&tx_id);
        pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.push(0x00);
        pkt.push(FAMILY_IPV4);
        pkt.extend_from_slice(&x_port.to_be_bytes());
        pkt.extend_from_slice(&x_ip);

        let parsed = parse_binding_response(&pkt, &tx_id).unwrap();
        assert_eq!(
            parsed,
            SocketAddr::new(IpAddr::V4(expected_ip), expected_port)
        );
    }

    #[test]
    fn parse_ipv6_xor_mapped_address() {
        let tx_id: TransactionId = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76,
        ];
        let expected_port: u16 = 51820;
        let expected_ip: Ipv6Addr = "2001:db8:1234:5678::42".parse().unwrap();

        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let x_port = expected_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let mut x_ip = expected_ip.octets();
        for i in 0..4 {
            x_ip[i] ^= cookie[i];
        }
        for i in 0..12 {
            x_ip[4 + i] ^= tx_id[i];
        }

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&MSG_TYPE_BINDING_SUCCESS.to_be_bytes());
        pkt.extend_from_slice(&24u16.to_be_bytes()); // attr header (4) + value (20)
        pkt.extend_from_slice(&cookie);
        pkt.extend_from_slice(&tx_id);
        pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        pkt.extend_from_slice(&20u16.to_be_bytes());
        pkt.push(0x00);
        pkt.push(FAMILY_IPV6);
        pkt.extend_from_slice(&x_port.to_be_bytes());
        pkt.extend_from_slice(&x_ip);

        let parsed = parse_binding_response(&pkt, &tx_id).unwrap();
        assert_eq!(
            parsed,
            SocketAddr::new(IpAddr::V6(expected_ip), expected_port)
        );
    }

    #[test]
    fn parse_falls_back_to_mapped_address_with_padding() {
        let tx_id: TransactionId = [0xAA; 12];
        let expected = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 44321);

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&MSG_TYPE_BINDING_SUCCESS.to_be_bytes());
        // Unknown attribute: header (4) + 3 bytes + 1 padding = 8
        // MAPPED-ADDRESS: header (4) + 8 bytes = 12 => total 20
        pkt.extend_from_slice(&20u16.to_be_bytes());
        pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        pkt.extend_from_slice(&tx_id);

        // Unknown attribute with non-4-byte length (tests 4-byte padding skip)
        pkt.extend_from_slice(&0x8022u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes());
        pkt.extend_from_slice(b"abc\x00");

        // MAPPED-ADDRESS
        pkt.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.push(0x00);
        pkt.push(FAMILY_IPV4);
        pkt.extend_from_slice(&44321u16.to_be_bytes());
        pkt.extend_from_slice(&[203, 0, 113, 9]);

        let parsed = parse_binding_response(&pkt, &tx_id).unwrap();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn rejects_mismatched_transaction_id_and_wireguard_packets() {
        let tx_id: TransactionId = [0x11; 12];
        let other_tx_id: TransactionId = [0x22; 12];

        // WireGuard handshake initiation starts with type=1, reserved=0,0,0
        let mut wg_pkt = [0u8; 148];
        wg_pkt[0] = 1;
        assert!(!looks_like_stun_packet(&wg_pkt));

        // Valid STUN header with wrong transaction ID
        let mut pkt = build_binding_request(&other_tx_id).to_vec();
        pkt[0..2].copy_from_slice(&MSG_TYPE_BINDING_SUCCESS.to_be_bytes());
        assert!(parse_binding_response(&pkt, &tx_id).is_err());
    }

    #[test]
    fn loopback_stun_roundtrip_and_hole_punch() {
        // Spawn a local mock STUN server on 127.0.0.1:0
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            let (n, client_addr) = server.recv_from(&mut buf).unwrap();
            assert_eq!(n, STUN_HEADER_LEN);
            let tx_id: TransactionId = buf[8..20].try_into().unwrap();

            let SocketAddr::V4(v4) = client_addr else {
                panic!("expected IPv4");
            };
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let x_port = v4.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let mut x_ip = v4.ip().octets();
            for i in 0..4 {
                x_ip[i] ^= cookie[i];
            }

            let mut resp = Vec::new();
            resp.extend_from_slice(&MSG_TYPE_BINDING_SUCCESS.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&cookie);
            resp.extend_from_slice(&tx_id);
            resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.push(0);
            resp.push(FAMILY_IPV4);
            resp.extend_from_slice(&x_port.to_be_bytes());
            resp.extend_from_slice(&x_ip);

            server.send_to(&resp, client_addr).unwrap();

            // Also verify receiving 2 hole-punch packets on the same socket
            for _ in 0..2 {
                let (pn, _) = server.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..pn], HOLE_PUNCH_PAYLOAD);
            }
        });

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local_addr = client.local_addr().unwrap();

        let discovered =
            query_stun_server(&client, &server_addr.to_string(), Duration::from_secs(2)).unwrap();
        assert_eq!(discovered, local_addr);

        let sent = punch_hole(&client, server_addr, 2, Duration::ZERO).unwrap();
        assert_eq!(sent, 2);

        handle.join().unwrap();
    }
}
