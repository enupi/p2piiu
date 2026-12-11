#[allow(dead_code)]
mod tun;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;

fn main() {
    println!(
        "p2piiu v{} (arch={}, os={}, endian={})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS,
        if cfg!(target_endian = "big") {
            "big"
        } else {
            "little"
        },
    );

    // Phase 1/2 smoke test: verify boringtun + ring + x25519-dalek + OS randomness work cleanly.
    let alice_secret = StaticSecret::random_from_rng(OsRng);
    let alice_public = PublicKey::from(&alice_secret);

    let bob_secret = StaticSecret::random_from_rng(OsRng);
    let bob_public = PublicKey::from(&bob_secret);

    println!("Generated ephemeral WireGuard keypair:");
    println!("  Alice public: {}", BASE64.encode(alice_public.as_bytes()));
    println!("  Bob   public: {}", BASE64.encode(bob_public.as_bytes()));

    let mut alice = Tunn::new(alice_secret, bob_public, None, Some(25), 1, None);
    let mut bob = Tunn::new(bob_secret, alice_public, None, Some(25), 2, None);

    let mut buf_a = [0u8; 2048];
    let mut buf_b = [0u8; 2048];

    // Minimal valid IPv4 header (20 bytes) to trigger a WireGuard Noise handshake initiation.
    let mut dummy_ipv4 = [0u8; 20];
    dummy_ipv4[0] = 0x45; // IPv4, IHL=5
    dummy_ipv4[3] = 20; // Total length = 20
    dummy_ipv4[8] = 64; // TTL
    dummy_ipv4[9] = 17; // UDP
    dummy_ipv4[12..16].copy_from_slice(&[10, 0, 0, 2]);
    dummy_ipv4[16..20].copy_from_slice(&[10, 0, 0, 1]);

    let init_len = match alice.encapsulate(&dummy_ipv4, &mut buf_a) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => panic!("unexpected encapsulate result: {other:?}"),
    };

    let resp_len = match bob.decapsulate(None, &buf_a[..init_len], &mut buf_b) {
        TunnResult::WriteToNetwork(pkt) => pkt.len(),
        other => panic!("unexpected bob decapsulate result: {other:?}"),
    };

    match alice.decapsulate(None, &buf_b[..resp_len], &mut buf_a) {
        TunnResult::WriteToNetwork(keepalive) => {
            println!(
                "boringtun handshake self-test PASSED (init={}B, resp={}B, confirm={}B)",
                init_len,
                resp_len,
                keepalive.len()
            );
        }
        other => panic!("unexpected alice handshake confirm result: {other:?}"),
    }
}
