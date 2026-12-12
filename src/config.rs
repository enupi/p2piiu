//! TOML configuration loading, validation, and CIDR (`AllowedIPs`) matching.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use boringtun::x25519::{PublicKey, StaticSecret};
use serde::Deserialize;

use crate::crypto;
use crate::stun::DEFAULT_STUN_SERVERS;
use crate::tun::TunMode;

/// Raw TOML document structure for `p2piiu.toml`.
#[derive(Debug, Deserialize)]
struct RawConfig {
    interface: RawInterfaceConfig,
    peer: RawPeerConfig,
    #[serde(default)]
    stun: RawStunConfig,
    #[serde(default)]
    signaling: Option<RawSignalingConfig>,
}

#[derive(Debug, Deserialize)]
struct RawInterfaceConfig {
    private_key: String,
    #[serde(default = "default_listen_port")]
    listen_port: u16,
    #[serde(default = "default_tun_device")]
    tun_device: String,
    #[serde(default = "default_tun_mode")]
    tun_mode: String,
    #[serde(default = "default_address")]
    address: String,
    #[serde(default = "default_mtu")]
    mtu: u16,
    #[serde(default = "default_auto_configure_tun")]
    auto_configure_tun: bool,
}

#[derive(Debug, Deserialize)]
struct RawPeerConfig {
    public_key: String,
    #[serde(default)]
    preshared_key: Option<String>,
    #[serde(default = "default_allowed_ips")]
    allowed_ips: Vec<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default = "default_keepalive")]
    persistent_keepalive: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct RawStunConfig {
    #[serde(default = "default_stun_servers")]
    servers: Vec<String>,
    #[serde(default = "default_stun_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_stun_refresh_secs")]
    refresh_interval_secs: u64,
}

impl Default for RawStunConfig {
    fn default() -> Self {
        Self {
            servers: default_stun_servers(),
            timeout_ms: default_stun_timeout_ms(),
            refresh_interval_secs: default_stun_refresh_secs(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawSignalingConfig {
    url: String,
    token: String,
    #[serde(default = "default_signaling_refresh_secs")]
    refresh_interval_secs: u64,
    #[serde(default = "default_punch_packets")]
    punch_packets: usize,
}

fn default_listen_port() -> u16 {
    51820
}

fn default_tun_device() -> String {
    "/dev/tun0".to_owned()
}

fn default_tun_mode() -> String {
    "ifhead".to_owned()
}

fn default_address() -> String {
    "10.0.0.2/24".to_owned()
}

fn default_mtu() -> u16 {
    1420
}

fn default_auto_configure_tun() -> bool {
    true
}

fn default_allowed_ips() -> Vec<String> {
    vec!["10.0.0.1/32".to_owned()]
}

fn default_keepalive() -> Option<u16> {
    Some(25)
}

fn default_stun_servers() -> Vec<String> {
    DEFAULT_STUN_SERVERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_stun_timeout_ms() -> u64 {
    2000
}

fn default_stun_refresh_secs() -> u64 {
    60
}

fn default_signaling_refresh_secs() -> u64 {
    30
}

fn default_punch_packets() -> usize {
    5
}

/// A parsed IPv4 or IPv6 CIDR prefix for WireGuard `AllowedIPs` validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        let (addr_str, prefix_str) = trimmed
            .split_once('/')
            .ok_or_else(|| format!("CIDR '{trimmed}' must include '/prefix'"))?;
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid IP address in CIDR '{trimmed}': {e}"))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|e| format!("invalid prefix length in CIDR '{trimmed}': {e}"))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 prefix /{prefix} exceeds 32 in '{trimmed}'"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 prefix /{prefix} exceeds 128 in '{trimmed}'"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains_v4(self, ip: Ipv4Addr) -> bool {
        match self {
            Self::V4 { network, mask } => (u32::from(ip) & mask) == network,
            Self::V6 { .. } => false,
        }
    }

    pub fn contains_v6(self, ip: Ipv6Addr) -> bool {
        match self {
            Self::V6 { network, mask } => (u128::from(ip) & mask) == network,
            Self::V4 { .. } => false,
        }
    }
}

/// Validated runtime configuration for `p2piiu`.
pub struct Config {
    pub interface: InterfaceConfig,
    pub peer: PeerConfig,
    pub stun: StunConfig,
    pub signaling: Option<SignalingConfig>,
}

pub struct InterfaceConfig {
    pub private_key: StaticSecret,
    pub public_key_b64: String,
    pub listen_port: u16,
    pub tun_device: String,
    pub tun_mode: TunMode,
    pub address: String,
    pub mtu: u16,
    pub auto_configure_tun: bool,
}

pub struct PeerConfig {
    pub public_key: PublicKey,
    pub public_key_b64: String,
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<IpCidr>,
    pub allowed_ips_raw: Vec<String>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<u16>,
}

pub struct StunConfig {
    pub servers: Vec<String>,
    pub timeout: Duration,
    #[cfg_attr(not(target_os = "netbsd"), allow(dead_code))]
    pub refresh_interval: Duration,
}

pub struct SignalingConfig {
    pub url: String,
    pub token: String,
    #[cfg_attr(not(target_os = "netbsd"), allow(dead_code))]
    pub refresh_interval: Duration,
    pub punch_packets: usize,
}

impl Config {
    /// Loads and validates a `p2piiu.toml` configuration file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::parse_toml(&content)
    }

    /// Parses and validates configuration from a TOML string.
    pub fn parse_toml(content: &str) -> Result<Self, String> {
        let raw: RawConfig =
            toml::from_str(content).map_err(|e| format!("failed to parse TOML config: {e}"))?;

        let private_key = crypto::parse_private_key(&raw.interface.private_key)
            .map_err(|e| format!("interface.private_key: {e}"))?;
        let local_public_b64 = crypto::public_key_base64(&private_key);
        let tun_mode = TunMode::parse(&raw.interface.tun_mode)?;

        if raw.interface.mtu < 576 {
            return Err(format!(
                "interface.mtu ({}) must be at least 576",
                raw.interface.mtu
            ));
        }

        let peer_public_key = crypto::parse_public_key(&raw.peer.public_key)
            .map_err(|e| format!("peer.public_key: {e}"))?;
        let preshared_key = match &raw.peer.preshared_key {
            Some(psk) if !psk.trim().is_empty() => {
                Some(crypto::decode_key32(psk).map_err(|e| format!("peer.preshared_key: {e}"))?)
            }
            _ => None,
        };

        if raw.peer.allowed_ips.is_empty() {
            return Err("peer.allowed_ips must contain at least one CIDR".to_owned());
        }
        let mut allowed_ips = Vec::with_capacity(raw.peer.allowed_ips.len());
        for cidr in &raw.peer.allowed_ips {
            allowed_ips.push(IpCidr::parse(cidr)?);
        }

        let endpoint = match &raw.peer.endpoint {
            Some(ep) if !ep.trim().is_empty() => Some(
                ep.trim()
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("peer.endpoint '{ep}': {e}"))?,
            ),
            _ => None,
        };

        let signaling = match raw.signaling {
            Some(s) if !s.url.trim().is_empty() => {
                let url = s.url.trim().trim_end_matches('/').to_owned();
                if !url.starts_with("https://") && !url.starts_with("http://") {
                    return Err(format!(
                        "signaling.url must start with https:// or http:// (got '{url}')"
                    ));
                }
                if s.token.trim().is_empty() {
                    return Err("signaling.token must not be empty".to_owned());
                }
                Some(SignalingConfig {
                    url,
                    token: s.token.trim().to_owned(),
                    refresh_interval: Duration::from_secs(s.refresh_interval_secs.max(5)),
                    punch_packets: s.punch_packets.clamp(1, 20),
                })
            }
            _ => None,
        };

        Ok(Self {
            interface: InterfaceConfig {
                private_key,
                public_key_b64: local_public_b64,
                listen_port: raw.interface.listen_port,
                tun_device: raw.interface.tun_device,
                tun_mode,
                address: raw.interface.address,
                mtu: raw.interface.mtu,
                auto_configure_tun: raw.interface.auto_configure_tun,
            },
            peer: PeerConfig {
                public_key: peer_public_key,
                public_key_b64: raw.peer.public_key.trim().to_owned(),
                preshared_key,
                allowed_ips,
                allowed_ips_raw: raw.peer.allowed_ips,
                endpoint,
                persistent_keepalive: raw.peer.persistent_keepalive,
            },
            stun: StunConfig {
                servers: raw.stun.servers,
                timeout: Duration::from_millis(raw.stun.timeout_ms.max(200)),
                refresh_interval: Duration::from_secs(raw.stun.refresh_interval_secs.max(10)),
            },
            signaling,
        })
    }

    pub fn is_allowed_v4(&self, ip: Ipv4Addr) -> bool {
        self.peer.allowed_ips.iter().any(|c| c.contains_v4(ip))
    }

    pub fn is_allowed_v6(&self, ip: Ipv6Addr) -> bool {
        self.peer.allowed_ips.iter().any(|c| c.contains_v6(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching_v4_and_v6() {
        let v4_24 = IpCidr::parse("10.0.0.2/24").unwrap();
        assert!(v4_24.contains_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(v4_24.contains_v4(Ipv4Addr::new(10, 0, 0, 254)));
        assert!(!v4_24.contains_v4(Ipv4Addr::new(10, 0, 1, 1)));

        let v4_all = IpCidr::parse("0.0.0.0/0").unwrap();
        assert!(v4_all.contains_v4(Ipv4Addr::new(192, 168, 1, 1)));

        let v6_64 = IpCidr::parse("fd00:1234::2/64").unwrap();
        assert!(v6_64.contains_v6("fd00:1234::1".parse().unwrap()));
        assert!(!v6_64.contains_v6("fd00:9999::1".parse().unwrap()));

        assert!(IpCidr::parse("10.0.0.1/33").is_err());
        assert!(IpCidr::parse("10.0.0.1").is_err());
    }

    #[test]
    fn parse_valid_config_toml() {
        let (priv_a, _pub_a) = crypto::generate_keypair_base64();
        let (_priv_b, pub_b) = crypto::generate_keypair_base64();

        let toml_str = format!(
            r#"
[interface]
private_key = "{priv_a}"
listen_port = 51820
tun_device = "/dev/tun0"
tun_mode = "ifhead"
address = "10.0.0.2/24"
mtu = 1420

[peer]
public_key = "{pub_b}"
allowed_ips = ["10.0.0.1/32"]
persistent_keepalive = 25

[signaling]
url = "https://p2piiu.example.workers.dev/"
token = "super-secret-token"
"#
        );

        let cfg = Config::parse_toml(&toml_str).unwrap();
        assert_eq!(cfg.interface.listen_port, 51820);
        assert_eq!(cfg.interface.tun_mode, TunMode::IfHead);
        assert!(cfg.interface.auto_configure_tun);
        assert!(cfg.is_allowed_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!cfg.is_allowed_v4(Ipv4Addr::new(10, 0, 0, 9)));
        let sig = cfg.signaling.unwrap();
        assert_eq!(sig.url, "https://p2piiu.example.workers.dev");
        assert_eq!(sig.punch_packets, 5);
    }
}
