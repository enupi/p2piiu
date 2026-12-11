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
  version                               Print version and target architecture info
  help                                  Show this help message",
        env!("CARGO_PKG_VERSION")
    );
}
