mod config;
mod crypto;
mod daemon;
mod signaling;
mod stun;
mod tun;

use std::env;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;

use crate::config::Config;
use crate::signaling::SignalingClient;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run_cli(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "run" => cmd_run(&args[1..]),
        "keygen" => {
            let (private_b64, public_b64) = crypto::generate_keypair_base64();
            println!("PrivateKey = {private_b64}");
            println!("PublicKey  = {public_b64}");
            Ok(())
        }
        "stun" => cmd_stun(&args[1..]),
        "wg-config" => cmd_wg_config(&args[1..]),
        "self-test" => cmd_self_test(),
        "version" | "--version" | "-V" => {
            println!(
                "p2piiu {} (arch={}, os={}, endian={})",
                env!("CARGO_PKG_VERSION"),
                env::consts::ARCH,
                env::consts::OS,
                if cfg!(target_endian = "big") {
                    "big"
                } else {
                    "little"
                }
            );
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!(
            "unknown command '{other}'. Run `p2piiu help` for usage."
        )),
    }
}

fn cmd_self_test() -> Result<(), String> {
    println!(
        "[self-test] p2piiu {} (arch={}, os={}, endian={})",
        env!("CARGO_PKG_VERSION"),
        env::consts::ARCH,
        env::consts::OS,
        if cfg!(target_endian = "big") {
            "big"
        } else {
            "little"
        }
    );

    // 1. boringtun Noise handshake + ChaCha20-Poly1305 AEAD data roundtrip + cross-endian vector
    crypto::verify_cross_endian_wireguard_vector()?;

    let alice_secret = StaticSecret::random_from_rng(OsRng);
    let alice_public = PublicKey::from(&alice_secret);
    let bob_secret = StaticSecret::random_from_rng(OsRng);
    let bob_public = PublicKey::from(&bob_secret);

    let mut alice = Tunn::new(alice_secret, bob_public, None, Some(25), 1, None);
    let mut bob = Tunn::new(bob_secret, alice_public, None, Some(25), 2, None);

    let mut buf_a = [0u8; 2048];
    let mut buf_b = [0u8; 2048];

    // Valid IPv4 packet carrying a recognizable payload (10.0.0.2 -> 10.0.0.1)
    let mut test_ip = [0u8; 32];
    test_ip[0] = 0x45;
    test_ip[3] = 32;
    test_ip[8] = 64;
    test_ip[9] = 17;
    test_ip[12..16].copy_from_slice(&[10, 0, 0, 2]);
    test_ip[16..20].copy_from_slice(&[10, 0, 0, 1]);
    test_ip[20..32].copy_from_slice(b"p2piiu-test!");

    let init_len = match alice.format_handshake_initiation(&mut buf_a, false) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => return Err(format!("boringtun handshake init failed: {other:?}")),
    };
    let resp_len = match bob.decapsulate(None, &buf_a[..init_len], &mut buf_b) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => return Err(format!("boringtun handshake resp failed: {other:?}")),
    };
    let confirm_len = match alice.decapsulate(None, &buf_b[..resp_len], &mut buf_a) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => return Err(format!("boringtun handshake confirm failed: {other:?}")),
    };
    match bob.decapsulate(None, &buf_a[..confirm_len], &mut buf_b) {
        TunnResult::Done => {}
        other => return Err(format!("boringtun confirm accept failed: {other:?}")),
    }

    let enc_len = match alice.encapsulate(&test_ip, &mut buf_a) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => return Err(format!("boringtun encapsulate failed: {other:?}")),
    };
    match bob.decapsulate(None, &buf_a[..enc_len], &mut buf_b) {
        TunnResult::WriteToTunnelV4(dec, src_ip) => {
            if dec != test_ip || src_ip.octets() != [10, 0, 0, 2] {
                return Err("boringtun decrypted IPv4 payload mismatch".to_owned());
            }
        }
        other => return Err(format!("boringtun decapsulate data failed: {other:?}")),
    }
    let _ = alice.update_timers(&mut buf_a);
    println!(
        "[PASS] 1/3 boringtun Noise + cross-endian LE->BE vector + ChaCha20-Poly1305 AEAD (enc={}B -> dec={}B)",
        enc_len,
        test_ip.len()
    );

    // 2. HTTPS (ureq + rustls/ring + webpki-roots) without OS OpenSSL
    let agent = signaling::build_https_agent(Duration::from_secs(5));
    let mut resp = agent
        .get("https://cloudflare.com/cdn-cgi/trace")
        .call()
        .map_err(|e| format!("HTTPS TLS self-test failed: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("HTTPS body read failed: {e}"))?;
    if status != 200 {
        return Err(format!("HTTPS self-test returned HTTP {status}"));
    }
    let tls_line = body
        .lines()
        .find(|l| l.starts_with("tls="))
        .unwrap_or("tls=unknown");
    let colo_line = body
        .lines()
        .find(|l| l.starts_with("colo="))
        .unwrap_or("colo=unknown");
    println!(
        "[PASS] 2/3 HTTPS (rustls + ring + webpki-roots): HTTP {status}, {tls_line}, {colo_line}"
    );

    // 3. Live RFC 5389 STUN external endpoint discovery
    let udp = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP bind failed: {e}"))?;
    let (ext, server) =
        stun::discover_external_addr(&udp, stun::DEFAULT_STUN_SERVERS, Duration::from_secs(2))
            .map_err(|e| format!("STUN self-test failed: {e}"))?;
    println!("[PASS] 3/3 STUN discovery: {ext} (via {server})");

    println!("[self-test] All checks PASSED!");
    Ok(())
}

fn parse_config_path(args: &[String], cmd_name: &str) -> Result<PathBuf, String> {
    let mut path = PathBuf::from("p2piiu.toml");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--config requires a file path".to_owned())?;
                path = PathBuf::from(raw);
            }
            other => return Err(format!("unknown option for `{cmd_name}`: '{other}'")),
        }
        i += 1;
    }
    Ok(path)
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let path = parse_config_path(args, "run")?;
    let cfg = Config::load(&path)?;
    daemon::run(cfg)
}

fn cmd_wg_config(args: &[String]) -> Result<(), String> {
    let path = parse_config_path(args, "wg-config")?;
    let cfg = Config::load(&path)?;

    // Optionally fetch the Wii U's currently registered external endpoint from signaling.
    let live_endpoint = cfg.signaling.as_ref().and_then(|sig| {
        let client =
            SignalingClient::new(sig.url.clone(), sig.token.clone(), Duration::from_secs(5));
        client
            .fetch_peer(&cfg.interface.public_key_b64)
            .ok()
            .flatten()
            .map(|(ep, _)| ep.to_string())
    });

    let peer_addr = cfg
        .peer
        .allowed_ips_raw
        .first()
        .cloned()
        .unwrap_or_else(|| "10.0.0.1/24".to_owned());
    let wiiu_ip = cfg
        .interface
        .address
        .split('/')
        .next()
        .unwrap_or("10.0.0.2");
    let endpoint_line = match live_endpoint {
        Some(ep) => format!("Endpoint = {ep}"),
        None => "# Endpoint = <WIIU_EXTERNAL_IP:PORT>  # Run after Wii U registers with signaling"
            .to_owned(),
    };

    println!("# WireGuard client config for remote PC to connect to Wii U ({wiiu_ip})");
    println!("[Interface]");
    println!("PrivateKey = <REMOTE_PC_PRIVATE_KEY>");
    println!("Address = {peer_addr}");
    println!("MTU = {}", cfg.interface.mtu);
    println!();
    println!("[Peer]");
    println!("PublicKey = {}", cfg.interface.public_key_b64);
    println!("AllowedIPs = {wiiu_ip}/32");
    println!("{endpoint_line}");
    println!(
        "PersistentKeepalive = {}",
        cfg.peer.persistent_keepalive.unwrap_or(25)
    );
    Ok(())
}

fn cmd_stun(args: &[String]) -> Result<(), String> {
    let mut server: Option<String> = None;
    let mut bind_addr = "0.0.0.0:0".to_owned();
    let mut timeout_ms: u64 = 2000;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" | "-s" => {
                i += 1;
                server = Some(
                    args.get(i)
                        .ok_or_else(|| "--server requires <host:port>".to_owned())?
                        .clone(),
                );
            }
            "--bind" | "-b" => {
                i += 1;
                bind_addr = args
                    .get(i)
                    .ok_or_else(|| "--bind requires <ip:port>".to_owned())?
                    .clone();
            }
            "--timeout-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--timeout-ms requires milliseconds".to_owned())?;
                timeout_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --timeout-ms '{raw}': {e}"))?;
            }
            other => return Err(format!("unknown option for `stun`: '{other}'")),
        }
        i += 1;
    }

    let socket = UdpSocket::bind(&bind_addr)
        .map_err(|e| format!("failed to bind UDP socket on {bind_addr}: {e}"))?;
    let local = socket
        .local_addr()
        .map_err(|e| format!("failed to query local socket addr: {e}"))?;
    let timeout = Duration::from_millis(timeout_ms);

    let (external, used_server) = if let Some(s) = server {
        let addr = stun::query_stun_server(&socket, &s, timeout)
            .map_err(|e| format!("STUN query failed ({s}): {e}"))?;
        (addr, s)
    } else {
        stun::discover_external_addr(&socket, stun::DEFAULT_STUN_SERVERS, timeout)
            .map_err(|e| format!("all STUN servers failed: {e}"))?
    };

    println!("Local    : {local}");
    println!("External : {external}");
    println!("Server   : {used_server}");
    Ok(())
}

fn print_usage() {
    println!(
        "\
p2piiu {} - Pure-Rust P2P WireGuard VPN + NAT traversal daemon for Wii U (NetBSD)

USAGE:
  p2piiu <COMMAND> [OPTIONS]

COMMANDS:
  run [--config <path>]                 Start the P2P VPN daemon (default: p2piiu.toml)
  keygen                                Generate a WireGuard X25519 keypair (Base64)
  stun [--server <host:port>] [--bind <ip:port>] [--timeout-ms <ms>]
                                        Discover external IP:Port via RFC 5389 STUN
  wg-config [--config <path>]           Print WireGuard client config template for remote PC
  self-test                             Verify boringtun AEAD, HTTPS (rustls/ring), and STUN
  version                               Print version and target architecture info
  help                                  Show this help message",
        env!("CARGO_PKG_VERSION")
    );
}
