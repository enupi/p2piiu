//! Main P2P WireGuard VPN daemon event loop.
//!
//! Orchestrates:
//! 1. Shared UDP socket bind (preserves NAT mapping across STUN, hole punching, and WireGuard)
//! 2. RFC 5389 STUN external endpoint discovery & periodic non-blocking refresh
//! 3. Cloudflare Workers HTTPS signaling (`POST /register`, `GET /peer`)
//! 4. UDP hole punching & proactive WireGuard Noise handshake initiation
//! 5. Single-threaded `poll(2)` loop (on NetBSD) multiplexing `/dev/tun0` and `UdpSocket`
//!    with `boringtun::noise::Tunn` encryption/decryption and 250ms timer ticks

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};

use crate::config::Config;
use crate::signaling::SignalingClient;
use crate::stun::{self, PendingStunRequest};
use crate::tun::{TunDevice, TunInterfacePlan};

const MAX_UDP_PACKET: usize = 65535;
const MAX_TUN_PACKET: usize = 65535;
#[cfg(target_os = "netbsd")]
const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(target_os = "netbsd")]
const STUN_PENDING_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(target_os = "netbsd")]
const STUN_INITIAL_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const SIGNALING_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const HOLE_PUNCH_INTERVAL: Duration = Duration::from_millis(40);
const PEER_INACTIVE_REPUNCH: Duration = Duration::from_secs(30);
const WG_ERR_LOG_INTERVAL: Duration = Duration::from_secs(2);

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Runs the `p2piiu` P2P VPN daemon until interrupted by `SIGINT` / `SIGTERM`.
pub fn run(config: Config) -> Result<(), String> {
    install_signal_handlers();

    println!(
        "[p2piiu] Starting v{} (arch={}, os={})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!(
        "[p2piiu] Local public key : {}",
        config.interface.public_key_b64
    );
    println!("[p2piiu] Peer public key  : {}", config.peer.public_key_b64);

    // 1. Bind a single UDP socket shared by STUN, UDP hole punching, and WireGuard.
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], config.interface.listen_port));
    let udp = UdpSocket::bind(bind_addr)
        .map_err(|e| format!("failed to bind UDP socket on {bind_addr}: {e}"))?;
    let local_udp = udp
        .local_addr()
        .map_err(|e| format!("failed to read local UDP socket addr: {e}"))?;
    println!("[p2piiu] Bound UDP socket : {local_udp}");

    // 2. Discover our external IP:Port via STUN.
    let mut external_addr: Option<SocketAddr> = if !config.stun.servers.is_empty() {
        match stun::discover_external_addr(&udp, &config.stun.servers, config.stun.timeout) {
            Ok((addr, server)) => {
                println!("[stun] External endpoint : {addr} (via {server})");
                Some(addr)
            }
            Err(err) => {
                eprintln!("[stun] Initial discovery failed (will retry periodically): {err}");
                None
            }
        }
    } else {
        None
    };

    // 3. Initialize Cloudflare Workers signaling client (if configured) and exchange endpoints.
    let signaling = config
        .signaling
        .as_ref()
        .map(|s| SignalingClient::new(s.url.clone(), s.token.clone(), SIGNALING_HTTP_TIMEOUT));

    let mut peer_endpoint = config.peer.endpoint;
    if let Some(ref client) = signaling {
        if let Some(ext) = external_addr {
            match client.register(&config.interface.public_key_b64, ext) {
                Ok(rec) => println!(
                    "[signaling] Registered self: {} (updated_at={})",
                    rec.endpoint, rec.updated_at
                ),
                Err(err) => eprintln!("[signaling] Initial /register failed: {err}"),
            }
        }
        match client.fetch_peer(&config.peer.public_key_b64) {
            Ok(Some((ep, updated_at))) => {
                println!("[signaling] Resolved peer endpoint: {ep} (updated_at={updated_at})");
                peer_endpoint = Some(ep);
            }
            Ok(None) => {
                println!("[signaling] Peer not registered yet; waiting for peer...");
            }
            Err(err) => eprintln!("[signaling] Initial /peer lookup failed: {err}"),
        }
    }

    // 4. Open NetBSD /dev/tun0 device.
    let tun =
        TunDevice::open(&config.interface.tun_device, config.interface.tun_mode).map_err(|e| {
            format!(
                "failed to open TUN device '{}' (mode={}): {e}",
                config.interface.tun_device,
                config.interface.tun_mode.as_str()
            )
        })?;
    println!(
        "[tun] Opened {} (mode={}, address={}, mtu={})",
        tun.path(),
        tun.mode().as_str(),
        config.interface.address,
        config.interface.mtu
    );

    if config.interface.auto_configure_tun {
        let plan = TunInterfacePlan::build(
            &config.interface.tun_device,
            &config.interface.address,
            &config.peer.allowed_ips_raw,
            config.interface.mtu,
        )?;
        tun.configure_interface(&plan)?;
        println!(
            "[tun] Configured {} ({} -> {}, netmask {}, mtu {}, UP)",
            plan.ifname, plan.local_ip, plan.peer_ip, plan.netmask, plan.mtu
        );
    }

    // 5. Initialize boringtun WireGuard Noise state machine.
    let mut tunn = Tunn::new(
        config.interface.private_key.clone(),
        config.peer.public_key,
        config.peer.preshared_key,
        config.peer.persistent_keepalive,
        1,
        None,
    );

    let mut dst_buf = vec![0u8; MAX_UDP_PACKET];

    // 6. Initial UDP hole punching + WireGuard handshake initiation if peer endpoint is known.
    let punch_count = config
        .signaling
        .as_ref()
        .map(|s| s.punch_packets)
        .unwrap_or(3);
    if let Some(ep) = peer_endpoint {
        punch_and_initiate(&udp, &mut tunn, ep, punch_count, &mut dst_buf);
    }

    udp.set_nonblocking(true)
        .map_err(|e| format!("failed to set UDP socket non-blocking: {e}"))?;

    println!("[p2piiu] Entering event loop (Ctrl-C to stop)");
    let state = LoopState {
        config,
        udp,
        tun,
        tunn,
        signaling,
        external_addr: &mut external_addr,
        peer_endpoint,
        punch_count,
        last_wg_err_log: None,
        logged_first_tunnel_rx: false,
        session_expired_logged: false,
    };

    run_event_loop(state, &mut dst_buf)
}

struct LoopState<'a> {
    config: Config,
    udp: UdpSocket,
    tun: TunDevice,
    tunn: Tunn,
    signaling: Option<SignalingClient>,
    external_addr: &'a mut Option<SocketAddr>,
    peer_endpoint: Option<SocketAddr>,
    punch_count: usize,
    last_wg_err_log: Option<Instant>,
    logged_first_tunnel_rx: bool,
    session_expired_logged: bool,
}

#[cfg(target_os = "netbsd")]
fn run_event_loop(mut state: LoopState<'_>, dst_buf: &mut [u8]) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let mut udp_buf = vec![0u8; MAX_UDP_PACKET];
    let mut tun_buf = vec![0u8; MAX_TUN_PACKET];

    let now = Instant::now();
    let mut last_wg_tick = now;
    let mut last_stun_refresh = now;
    let mut last_signaling_refresh = now;
    let mut last_peer_rx: Option<Instant> = None;
    let mut last_ehostdown_warn: Option<Instant> = None;
    let mut pending_stun: Option<PendingStunRequest> = None;
    let mut stun_server_idx: usize = 0;
    let mut signaling_dirty = false;

    let udp_fd = state.udp.as_raw_fd();
    let tun_fd = state.tun.as_raw_fd();

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        let elapsed_wg = last_wg_tick.elapsed();
        let timeout_ms = WG_TIMER_INTERVAL
            .saturating_sub(elapsed_wg)
            .as_millis()
            .clamp(1, 250) as libc::c_int;

        let mut pollfds = [
            libc::pollfd {
                fd: udp_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: tun_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: `pollfds` is a valid 2-element array of `libc::pollfd`.
        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, timeout_ms) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll(2) failed: {err}"));
        }

        // A. Handle inbound UDP datagrams (STUN responses + WireGuard packets).
        if (pollfds[0].revents & libc::POLLIN) != 0 {
            drain_udp_socket(
                &mut state,
                &mut udp_buf,
                dst_buf,
                &mut pending_stun,
                &mut last_peer_rx,
                &mut signaling_dirty,
            );
        }

        // B. Handle outbound IP packets read from /dev/tun0.
        if (pollfds[1].revents & libc::POLLIN) != 0 {
            drain_tun_device(&mut state, &mut tun_buf, dst_buf, &mut last_ehostdown_warn);
        }

        // C. Drive boringtun's 250ms timers (keepalives, handshake retries, session expiry).
        if last_wg_tick.elapsed() >= WG_TIMER_INTERVAL {
            last_wg_tick = Instant::now();
            drive_wg_timers(&mut state, dst_buf);
        }

        // D. Expire timed-out in-flight STUN request and kick off periodic STUN refresh.
        if let Some(pending) = pending_stun
            && pending.sent_at.elapsed() >= STUN_PENDING_TIMEOUT
        {
            pending_stun = None;
            if !state.config.stun.servers.is_empty() {
                stun_server_idx = (stun_server_idx + 1) % state.config.stun.servers.len();
            }
        }

        let stun_refresh_interval = if state.external_addr.is_none() {
            STUN_INITIAL_RETRY_INTERVAL.min(state.config.stun.refresh_interval)
        } else {
            state.config.stun.refresh_interval
        };

        if pending_stun.is_none()
            && !state.config.stun.servers.is_empty()
            && last_stun_refresh.elapsed() >= stun_refresh_interval
        {
            last_stun_refresh = Instant::now();
            let server = &state.config.stun.servers[stun_server_idx];
            match stun::send_binding_request(&state.udp, server) {
                Ok((req, _target)) => pending_stun = Some(req),
                Err(err) => {
                    eprintln!("[stun] Failed to send refresh request to {server}: {err}");
                    stun_server_idx = (stun_server_idx + 1) % state.config.stun.servers.len();
                }
            }
        }

        // E. Periodic Cloudflare Workers signaling refresh (and immediate update on NAT change).
        if let Some(ref sig_cfg) = state.config.signaling {
            let due =
                signaling_dirty || last_signaling_refresh.elapsed() >= sig_cfg.refresh_interval;
            if due {
                signaling_dirty = false;
                last_signaling_refresh = Instant::now();
                refresh_signaling(&mut state, dst_buf, last_peer_rx);
            }
        }
    }

    println!("[p2piiu] Shutdown requested; closing tunnel cleanly.");
    Ok(())
}

#[cfg(not(target_os = "netbsd"))]
fn run_event_loop(mut state: LoopState<'_>, dst_buf: &mut [u8]) -> Result<(), String> {
    // Keep shared helper functions referenced on non-NetBSD hosts so clippy verifies them.
    let mut udp_buf = vec![0u8; MAX_UDP_PACKET];
    let mut tun_buf = vec![0u8; MAX_TUN_PACKET];
    let mut pending_stun: Option<PendingStunRequest> = None;
    let mut last_peer_rx: Option<Instant> = None;
    let mut last_ehostdown_warn: Option<Instant> = None;
    let mut signaling_dirty = false;

    drain_udp_socket(
        &mut state,
        &mut udp_buf,
        dst_buf,
        &mut pending_stun,
        &mut last_peer_rx,
        &mut signaling_dirty,
    );
    drain_tun_device(&mut state, &mut tun_buf, dst_buf, &mut last_ehostdown_warn);
    drive_wg_timers(&mut state, dst_buf);
    refresh_signaling(&mut state, dst_buf, last_peer_rx);

    Err("event loop is only supported on NetBSD".to_owned())
}

fn drain_udp_socket(
    state: &mut LoopState<'_>,
    udp_buf: &mut [u8],
    dst_buf: &mut [u8],
    pending_stun: &mut Option<PendingStunRequest>,
    last_peer_rx: &mut Option<Instant>,
    signaling_dirty: &mut bool,
) {
    loop {
        match state.udp.recv_from(udp_buf) {
            Ok((n, src_addr)) => {
                let datagram = &udp_buf[..n];

                // 1. Intercept matching RFC 5389 STUN responses on the shared socket.
                if let Some(pending) = *pending_stun
                    && stun::looks_like_stun_packet(datagram)
                    && let Ok(new_ext) = stun::parse_binding_response(datagram, &pending.tx_id)
                {
                    *pending_stun = None;
                    if *state.external_addr != Some(new_ext) {
                        println!("[stun] External endpoint updated: {new_ext}");
                        *state.external_addr = Some(new_ext);
                        *signaling_dirty = true;
                    }
                    continue;
                }

                // 2. Hand WireGuard packets to boringtun.
                handle_inbound_wg(state, src_addr, datagram, dst_buf, last_peer_rx);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("[udp] recv_from error: {e}");
                break;
            }
        }
    }
}

fn handle_inbound_wg(
    state: &mut LoopState<'_>,
    src_addr: SocketAddr,
    datagram: &[u8],
    dst_buf: &mut [u8],
    last_peer_rx: &mut Option<Instant>,
) {
    match state
        .tunn
        .decapsulate(Some(src_addr.ip()), datagram, dst_buf)
    {
        TunnResult::Done => {}
        TunnResult::Err(err) => {
            let should_log = state
                .last_wg_err_log
                .map(|t| t.elapsed() >= WG_ERR_LOG_INTERVAL)
                .unwrap_or(true);
            if should_log {
                state.last_wg_err_log = Some(Instant::now());
                let pkt_type = datagram.first().copied().unwrap_or(0);
                eprintln!(
                    "[wg] Rejected UDP datagram from {src_addr} ({}B, first_byte={pkt_type}): {err:?}",
                    datagram.len()
                );
            }
        }
        TunnResult::WriteToNetwork(reply) => {
            update_peer_endpoint(&mut state.peer_endpoint, src_addr);
            *last_peer_rx = Some(Instant::now());
            state.session_expired_logged = false;
            let reply_len = reply.len();
            if let Err(err) = state.udp.send_to(reply, src_addr) {
                eprintln!("[udp] failed to send WireGuard reply to {src_addr}: {err}");
            } else if reply_len == 92 {
                println!("[wg] Sent WireGuard handshake response (92B) to {src_addr}");
            } else if reply_len == 64 {
                println!("[wg] Sent WireGuard cookie reply (64B) to {src_addr}");
            }

            // Flush any plaintext IP packets queued while waiting for the handshake to finish.
            while let TunnResult::WriteToNetwork(queued) =
                state.tunn.decapsulate(None, &[], dst_buf)
            {
                if let Err(err) = state.udp.send_to(queued, src_addr) {
                    eprintln!("[udp] failed to flush queued packet to {src_addr}: {err}");
                    break;
                }
            }
        }
        TunnResult::WriteToTunnelV4(ip_pkt, inner_src) => {
            update_peer_endpoint(&mut state.peer_endpoint, src_addr);
            *last_peer_rx = Some(Instant::now());
            state.session_expired_logged = false;
            if !state.config.is_allowed_v4(inner_src) {
                eprintln!("[wg] Dropped IPv4 packet from disallowed source {inner_src}");
                return;
            }
            if !state.logged_first_tunnel_rx {
                state.logged_first_tunnel_rx = true;
                println!("[wg] Tunnel data active (received IPv4 packet from {inner_src})");
            }
            if let Err(err) = state.tun.write_packet(ip_pkt) {
                eprintln!("[tun] write IPv4 packet failed: {err}");
            }
        }
        TunnResult::WriteToTunnelV6(ip_pkt, inner_src) => {
            update_peer_endpoint(&mut state.peer_endpoint, src_addr);
            *last_peer_rx = Some(Instant::now());
            state.session_expired_logged = false;
            if !state.config.is_allowed_v6(inner_src) {
                eprintln!("[wg] Dropped IPv6 packet from disallowed source {inner_src}");
                return;
            }
            if !state.logged_first_tunnel_rx {
                state.logged_first_tunnel_rx = true;
                println!("[wg] Tunnel data active (received IPv6 packet from {inner_src})");
            }
            if let Err(err) = state.tun.write_packet(ip_pkt) {
                eprintln!("[tun] write IPv6 packet failed: {err}");
            }
        }
    }
}

fn drain_tun_device(
    state: &mut LoopState<'_>,
    tun_buf: &mut [u8],
    dst_buf: &mut [u8],
    last_ehostdown_warn: &mut Option<Instant>,
) {
    loop {
        match state.tun.read_packet(tun_buf) {
            Ok(n) if n > 0 => {
                let Some(peer_ep) = state.peer_endpoint else {
                    continue;
                };
                match state.tunn.encapsulate(&tun_buf[..n], dst_buf) {
                    TunnResult::WriteToNetwork(wg_pkt) => {
                        if let Err(err) = state.udp.send_to(wg_pkt, peer_ep) {
                            eprintln!("[udp] send_to({peer_ep}) failed: {err}");
                        }
                    }
                    TunnResult::Done => {}
                    TunnResult::Err(err) => {
                        eprintln!("[wg] encapsulate error: {err:?}");
                    }
                    _ => {}
                }
            }
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_ehostdown(&e) => {
                let should_warn = last_ehostdown_warn
                    .map(|t| t.elapsed() >= Duration::from_secs(10))
                    .unwrap_or(true);
                if should_warn {
                    *last_ehostdown_warn = Some(Instant::now());
                    eprintln!(
                        "[tun] Interface {} is not configured yet (EHOSTDOWN). Run `ifconfig tun0 ... up`.",
                        state.tun.path()
                    );
                }
                std::thread::sleep(Duration::from_millis(200));
                break;
            }
            Err(e) => {
                eprintln!("[tun] read error: {e}");
                break;
            }
        }
    }
}

fn drive_wg_timers(state: &mut LoopState<'_>, dst_buf: &mut [u8]) {
    match state.tunn.update_timers(dst_buf) {
        TunnResult::Done => {}
        TunnResult::WriteToNetwork(wg_pkt) => {
            state.session_expired_logged = false;
            if let Some(peer_ep) = state.peer_endpoint
                && let Err(err) = state.udp.send_to(wg_pkt, peer_ep)
            {
                eprintln!("[wg] timer send_to({peer_ep}) failed: {err}");
            }
        }
        TunnResult::Err(WireGuardError::ConnectionExpired) => {
            if !state.session_expired_logged {
                state.session_expired_logged = true;
                eprintln!("[wg] Session expired; awaiting next handshake");
            }
        }
        TunnResult::Err(err) => {
            eprintln!("[wg] update_timers error: {err:?}");
        }
        _ => {}
    }
}

fn refresh_signaling(state: &mut LoopState<'_>, dst_buf: &mut [u8], last_peer_rx: Option<Instant>) {
    let Some(ref client) = state.signaling else {
        return;
    };

    if let Some(ext) = *state.external_addr
        && let Err(err) = client.register(&state.config.interface.public_key_b64, ext)
    {
        eprintln!("[signaling] /register failed: {err}");
    }

    match client.fetch_peer(&state.config.peer.public_key_b64) {
        Ok(Some((fetched_ep, _updated_at))) => {
            let endpoint_changed = state.peer_endpoint != Some(fetched_ep);
            let peer_inactive = last_peer_rx
                .map(|t| t.elapsed() >= PEER_INACTIVE_REPUNCH)
                .unwrap_or(true);

            if endpoint_changed {
                println!("[signaling] Peer endpoint updated: {fetched_ep}");
                state.peer_endpoint = Some(fetched_ep);
                state.session_expired_logged = false;
                punch_and_initiate(
                    &state.udp,
                    &mut state.tunn,
                    fetched_ep,
                    state.punch_count,
                    dst_buf,
                );
            } else if peer_inactive {
                state.session_expired_logged = false;
                punch_and_initiate(
                    &state.udp,
                    &mut state.tunn,
                    fetched_ep,
                    state.punch_count.min(3),
                    dst_buf,
                );
            }
        }
        Ok(None) => {}
        Err(err) => {
            eprintln!("[signaling] /peer lookup failed: {err}");
        }
    }
}

fn punch_and_initiate(
    udp: &UdpSocket,
    tunn: &mut Tunn,
    peer_ep: SocketAddr,
    punch_count: usize,
    dst_buf: &mut [u8],
) {
    match stun::punch_hole(udp, peer_ep, punch_count, HOLE_PUNCH_INTERVAL) {
        Ok(n) => println!("[nat] Sent {n} UDP hole-punch probes to {peer_ep}"),
        Err(err) => eprintln!("[nat] Hole-punch to {peer_ep} failed: {err}"),
    }

    if let TunnResult::WriteToNetwork(init_pkt) = tunn.format_handshake_initiation(dst_buf, false) {
        if let Err(err) = udp.send_to(init_pkt, peer_ep) {
            eprintln!("[wg] Handshake initiation to {peer_ep} failed: {err}");
        } else {
            println!("[wg] Sent WireGuard handshake initiation to {peer_ep}");
        }
    }
}

fn update_peer_endpoint(slot: &mut Option<SocketAddr>, new_ep: SocketAddr) {
    if *slot != Some(new_ep) {
        println!("[wg] Peer endpoint roamed to {new_ep}");
        *slot = Some(new_ep);
    }
}

fn is_ehostdown(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EHOSTDOWN)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

#[cfg(unix)]
fn install_signal_handlers() {
    extern "C" fn handle_signal(_sig: libc::c_int) {
        STOP_REQUESTED.store(true, Ordering::Relaxed);
    }

    // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
}
