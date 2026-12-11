#[allow(dead_code)]
mod crypto;
#[allow(dead_code)]
mod stun;
#[allow(dead_code)]
mod tun;

use std::env;
use std::net::UdpSocket;
use std::process::ExitCode;
use std::time::Duration;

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
        "keygen" => {
            let (private_b64, public_b64) = crypto::generate_keypair_base64();
            println!("PrivateKey = {private_b64}");
            println!("PublicKey  = {public_b64}");
            Ok(())
        }
        "stun" => cmd_stun(&args[1..]),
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
  keygen                                Generate a WireGuard X25519 keypair (Base64)
  stun [--server <host:port>] [--bind <ip:port>] [--timeout-ms <ms>]
                                        Discover external IP:Port via RFC 5389 STUN
  version                               Print version and target architecture info
  help                                  Show this help message",
        env!("CARGO_PKG_VERSION")
    );
}
