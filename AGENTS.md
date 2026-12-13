# Rust Code Style Guidelines

## Core Style

- **Edition**: Rust 2024
- **Formatting**: Standard `rustfmt` (4-space indentation, opening brace on same line, single space around operators and commas)
- **Naming**: `PascalCase` for types/traits/enums, `snake_case` for functions/modules/variables, `SCREAMING_SNAKE_CASE` for constants
- **Comments**: Concise module-level (`//!`) and public item (`///`) doc comments explaining intent and invariants

## File Organization

- Logical module grouping by responsibility under `src/`
- Platform-specific code isolated via `#[cfg(target_os = "netbsd")]` with host stubs (`src/tun/stub.rs`) so linting and unit tests run on any OS
- Vendored upstream crate patches under `patches/`
- Build, sysroot, and NetBSD service scripts under `scripts/`
- Cloudflare Workers signaling API isolated under `worker/`

## Modern Rust 2024 Features

- **Let chains**: Prefer `if let ... && ...` to reduce nesting
- **I/O safety**: Use `OwnedFd` / `AsRawFd` rather than unmanaged raw file descriptors
- **Zero-copy vectored I/O**: Use `readv(2)` / `writev(2)` for NetBSD `TUNSIFHEAD` 4-byte address-family framing
- **Explicit wire endianness**: Always use `to_be_bytes` / `from_be_bytes` / `to_le_bytes` / `from_le_bytes` (critical for 32-bit Big-Endian PowerPC)
- **Clean process exit**: Return `ExitCode` from `main`

## Code Structure

- Early returns and `?` propagation to keep control flow flat
- Single responsibility per module and helper function
- Keep protocol parsing, CIDR matching, and configuration planning pure and platform-independent so they can be unit-tested on the host
- Rate-limit or deduplicate noisy network/timer error logs in the event loop

## Error Handling

- Return `Result<T, E>` across all I/O, crypto, config, and network boundaries
- Avoid casual `unwrap()` / `expect()` outside unit tests or immediately-checked invariants
- Attach contextual prefixes via `.map_err(|e| format!(...))`
- Handle transient non-blocking I/O errors (`WouldBlock`, `Interrupted`, NetBSD `EHOSTDOWN`) gracefully without aborting the daemon

## Architecture

- Single-threaded `libc::poll(2)` event loop on NetBSD — avoid heavy async runtimes (`tokio`) to keep binary size and RAM usage minimal on Wii U
- Share one bound `std::net::UdpSocket` across STUN discovery, UDP hole punching, and WireGuard traffic so NAT port mappings remain consistent
- Reuse `ring` (already required by `boringtun`) with `rustls` + `webpki-roots` in `ureq` for zero external OpenSSL runtime dependency

## Unsafe & Platform Boundaries

- Confine `unsafe` strictly to POSIX/NetBSD syscall boundaries (`open`, `ioctl`, `readv`, `writev`, `poll`, `signal`)
- Document every `unsafe` block with an explicit `// SAFETY:` comment
- Verify NetBSD `ioctl` numbers directly against target headers (`<net/if_tun.h>`, `<sys/ioccom.h>`, `<sys/filio.h>`)
- Preserve clean `SIGINT` / `SIGTERM` shutdown via an async-signal-safe `AtomicBool`

## Testing & Quality Checks

- Keep `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` green with zero warnings on `p2piiu`
- Validate cross-endian (`Little-Endian -> Big-Endian`) WireGuard interoperability via `verify_cross_endian_wireguard_vector`
- Run `p2piiu self-test` on real Wii U hardware after cross-compilation to verify AEAD, TLSv1.3 HTTPS, and live STUN

## Overview

`p2piiu` is a pure-Rust, single-binary P2P WireGuard VPN and NAT traversal daemon targeting **Wii U running NetBSD (`evbppc` / 32-bit Big-Endian PowerPC)**. It combines RFC 5389 STUN external endpoint discovery, a lightweight Cloudflare Workers + KV signaling API, UDP hole punching, `boringtun` WireGuard Noise encryption, and a native NetBSD `tun(4)` wrapper so remote WireGuard clients (PC or mobile) can SSH directly into the Wii U (`10.0.0.2`) without port forwarding or relay servers.

## Architecture

### Core Components

**CLI & Event Loop:**

- `run_cli` (`src/main.rs:32`) - Subcommand dispatcher (`run`, `keygen`, `stun`, `wg-config`, `self-test`, `version`)
- `cmd_self_test` (`src/main.rs:69`) - On-device self-test for cross-endian WireGuard AEAD, `rustls`/`ring` HTTPS, and STUN
- `daemon::run` (`src/daemon.rs:40`) - Startup orchestrator (UDP bind → STUN → signaling → `/dev/tun0` → hole punch → loop)
- `run_event_loop` (`src/daemon.rs:198`) - NetBSD single-threaded `poll(2)` loop multiplexing UDP socket, `/dev/tun0`, 250ms WireGuard timers, and periodic STUN/signaling refresh
- `handle_inbound_wg` (`src/daemon.rs:382`) - WireGuard decapsulation, endpoint roaming, queued packet flushing, and `AllowedIPs` filtering

**Configuration & Cryptography:**

- `Config` (`src/config.rs:209`) - TOML parser and validator for `p2piiu.toml`
- `IpCidr` (`src/config.rs:143`) - IPv4/IPv6 CIDR matching for WireGuard `AllowedIPs`
- `generate_keypair_base64` (`src/crypto.rs:10`) - X25519 WireGuard keypair generation and Base64 helpers
- `verify_cross_endian_wireguard_vector` (`src/crypto.rs:50`) - Verifies Big-Endian Wii U decapsulation against a Little-Endian (`x86_64`) WireGuard handshake vector

**NetBSD `tun(4)` Layer:**

- `TunMode` (`src/tun/mod.rs:27`) - `IfHead` (4-byte big-endian AF header, IPv4/IPv6) and `Raw` (IPv4-only) framing modes
- `TunInterfacePlan` (`src/tun/mod.rs:65`) - Pure IPv4 interface/netmask/route planner derived from `p2piiu.toml`
- `TunDevice` NetBSD backend (`src/tun/netbsd.rs:51`) - `/dev/tun0` `ioctl` setup (`TUNSLMODE`, `TUNSIFHEAD`, `TUNGIFHEAD`, `FIONBIO`), `readv`/`writev` packet I/O, and automatic `/sbin/ifconfig` + `/sbin/route` configuration
- `TunDevice` host stub (`src/tun/stub.rs:12`) - Non-NetBSD stub enabling host compilation and testing

**NAT Traversal & Signaling:**

- `build_binding_request` (`src/stun.rs:58`) & `parse_binding_response` (`src/stun.rs:82`) - RFC 5389 STUN client (`XOR-MAPPED-ADDRESS` + `MAPPED-ADDRESS` fallback)
- `discover_external_addr` (`src/stun.rs:311`) & `punch_hole` (`src/stun.rs:340`) - Multi-server STUN failover and UDP hole punching
- `SignalingClient` (`src/signaling.rs:53`) & `build_https_agent` (`src/signaling.rs:18`) - `ureq` + `rustls` (`ring` + `webpki-roots`) HTTPS client for `/register` and `/peer`
- Cloudflare Workers API (`worker/src/index.ts:87`) - `GET /health`, `POST /register`, `GET /peer` with constant-time Bearer auth and KV TTL

**Vendored Patches & System Integration:**

- `patches/boringtun/` - `boringtun 0.7.1` patched to use `CLOCK_MONOTONIC` instead of `CLOCK_BOOTTIME` on NetBSD (`patches/boringtun/src/sleepyinstant/unix.rs`) and `crate-type = ["rlib"]`
- `scripts/rc.d/p2piiu` - NetBSD `rc.d` boot-time service script (`REQUIRE: NETWORKING ntpdate`)

## Build & Development

### Prerequisites

- Rust `nightly` toolchain with `rust-src`, `clippy`, and `rustfmt`
- PowerPC (`ppc32`) capable `clang` + `ld.lld` + `llvm-ar` (e.g., MSYS2 CLANG64 on Windows)
- Python 3 (for extracting the NetBSD `evbppc` sysroot; defaults to NetBSD 10.0 for 10.x/11.x ABI compatibility)
- Cloudflare `wrangler` (for deploying `worker/`)

### First-Time Sysroot Setup

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup-netbsd-sysroot.ps1
```

### Quality Checks & Cross-Building

```powershell
# Host unit tests
cargo test

# Format check + clippy (-D warnings) + Wii U dev cross-build (powerpc-unknown-netbsd)
powershell -ExecutionPolicy Bypass -File scripts\build-wiiu.ps1

# Release cross-build for distribution (NetBSD 10.0 ABI, stripped + path-remapped, compatible with NetBSD 10.x & 11.x)
powershell -ExecutionPolicy Bypass -File scripts\build-wiiu.ps1 -Release -NetBsdVersion 10.0
```

> Use the default `dev` profile (`Cargo.toml` sets `opt-level = 2` for dependencies and `opt-level = 0` + `debug = "line-tables-only"` for `p2piiu`) for fast iteration with full crypto speed; only run `--release` when explicitly requested.

## Key Configuration Parameters (`p2piiu.toml`)

**`[interface]`:**

- `private_key` - Base64 X25519 private key (generate via `p2piiu keygen`)
- `listen_port` - Local UDP port shared by STUN, hole punching, and WireGuard (default `51820`)
- `tun_device` - NetBSD TUN character device path (default `"/dev/tun0"`)
- `tun_mode` - `"ifhead"` (4-byte AF header, IPv4/IPv6, recommended) or `"raw"` (IPv4-only)
- `address` - Tunnel interface CIDR (default `"10.0.0.2/24"`)
- `mtu` - Tunnel MTU (default `1420`)
- `auto_configure_tun` - Automatically run `/sbin/ifconfig` and `/sbin/route` after opening `/dev/tun0` (default `true`)

**`[peer]`:**

- `public_key` - Peer's Base64 WireGuard public key
- `preshared_key` - Optional Base64 pre-shared key
- `allowed_ips` - Permitted inner source CIDRs (default `["10.0.0.1/32"]`)
- `endpoint` - Optional static `IP:Port` fallback
- `persistent_keepalive` - NAT keepalive interval in seconds (default `25`)

**`[stun]`:**

- `servers` - Ordered list of STUN servers (`host:port`)
- `timeout_ms` - Per-server timeout in milliseconds (default `2000`)
- `refresh_interval_secs` - Periodic external endpoint re-discovery interval (default `60`)

**`[signaling]`:**

- `url` - Deployed Cloudflare Workers base URL
- `token` - Shared Bearer token matching `SECRET_TOKEN`
- `refresh_interval_secs` - Registration and peer polling interval (default `30`)
- `punch_packets` - Number of UDP hole-punch probes per burst (default `5`)

## Development Workflow

1. Make changes under `src/` (or `worker/src/`)
2. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`
3. Cross-build for Wii U via `powershell -ExecutionPolicy Bypass -File scripts\build-wiiu.ps1`
4. Transfer `target/powerpc-unknown-netbsd/debug/p2piiu` to Wii U and verify with `p2piiu self-test`
5. Keep `docs/SPECIFICATION.md` and `README.md` synchronized with any CLI, config, or architecture changes
6. Commit logical units using Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `chore:`)

## File Organization

```text
p2piiu/
├── Cargo.toml                  # Crate manifest, [patch.crates-io], fast dev build profiles
├── p2piiu.example.toml         # Annotated example configuration
├── docs/
│   └── SPECIFICATION.md        # Architecture, protocol, and cross-compile specification
├── patches/
│   └── boringtun/              # boringtun 0.7.1 patched for NetBSD CLOCK_MONOTONIC
├── scripts/
│   ├── build-wiiu.ps1          # Format/clippy checks + powerpc-unknown-netbsd cross-build
│   ├── setup-netbsd-sysroot.*  # NetBSD 11.1 evbppc sysroot builder
│   └── rc.d/p2piiu             # NetBSD rc.d boot-time service script
├── src/
│   ├── main.rs                 # CLI entry point and self-test subcommand
│   ├── config.rs               # TOML config loader and CIDR AllowedIPs matcher
│   ├── crypto.rs               # X25519 key helpers and cross-endian WireGuard vector check
│   ├── daemon.rs               # NetBSD poll(2) WireGuard + STUN + signaling event loop
│   ├── signaling.rs            # ureq + rustls/ring HTTPS signaling client
│   ├── stun.rs                 # RFC 5389 STUN client and UDP hole punching
│   └── tun/
│       ├── mod.rs              # TunMode, AF header helpers, and TunInterfacePlan
│       ├── netbsd.rs           # NetBSD tun(4) ioctl/readv/writev + ifconfig/route setup
│       └── stub.rs             # Non-NetBSD host stub
└── worker/
    ├── src/index.ts            # Cloudflare Workers + KV signaling API
    ├── wrangler.toml           # Template Worker configuration (no secrets)
    └── package.json
```

## Platform & Performance Notes

- **NetBSD `tun(4)` Interface Reset**: Closing `/dev/tun0` clears `IFF_UP` and marks the interface `DETACHED`. Keep `auto_configure_tun = true` so restarts and reboots bring `tun0` back `UP` automatically.
- **NetBSD PowerPC32 Linking**: `scripts/build-wiiu.ps1` passes `-C relocation-model=static` (to avoid `ld.lld` `_SDA_BASE_` relocation failures in NetBSD `crt0.o`) and `-Wl,-m -Wl,elf32ppc`.
- **Minimal Runtime Dependencies**: The cross-compiled binary dynamically links only NetBSD base libraries (`libc.so.12`, `libpthread.so.1`, `libgcc_s.so.1`); no pkgsrc OpenSSL or runtime packages are needed.
- **Boot-Time Resilience**: If initial STUN fails while Wi-Fi is still associating, the event loop retries STUN every 5 seconds until an external endpoint is obtained and immediately triggers signaling registration.
- **Secrets Hygiene**: Never commit `p2piiu.toml`, `p2piiu.local.toml`, `worker/wrangler.local.toml`, private keys, KV namespace IDs, or bearer tokens.
