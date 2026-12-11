//! WireGuard X25519 key generation and Base64 encoding/decoding helpers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;

/// Generates a fresh WireGuard X25519 `(private_key_b64, public_key_b64)` pair.
pub fn generate_keypair_base64() -> (String, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (
        BASE64.encode(secret.to_bytes()),
        BASE64.encode(public.as_bytes()),
    )
}

/// Decodes a standard Base64-encoded 32-byte WireGuard key.
pub fn decode_key32(b64: &str) -> Result<[u8; 32], String> {
    let raw = BASE64
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 key: {e}"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32-byte WireGuard key, got {} bytes", v.len()))?;
    Ok(bytes)
}

/// Parses a Base64 WireGuard private key into `boringtun::x25519::StaticSecret`.
pub fn parse_private_key(b64: &str) -> Result<StaticSecret, String> {
    Ok(StaticSecret::from(decode_key32(b64)?))
}

/// Parses a Base64 WireGuard public key into `boringtun::x25519::PublicKey`.
pub fn parse_public_key(b64: &str) -> Result<PublicKey, String> {
    Ok(PublicKey::from(decode_key32(b64)?))
}

/// Derives the Base64 public key corresponding to a `StaticSecret`.
pub fn public_key_base64(secret: &StaticSecret) -> String {
    let public = PublicKey::from(secret);
    BASE64.encode(public.as_bytes())
}

/// Verifies cross-endian WireGuard interoperability against a Little-Endian (`x86_64`) test vector.
///
/// Confirms that X25519 key derivation, Blake2s MAC1/HMAC, TAI64N timestamp parsing, and
/// ChaCha20-Poly1305 AEAD on Big-Endian PowerPC match Little-Endian WireGuard clients byte-for-byte.
pub fn verify_cross_endian_wireguard_vector() -> Result<(), String> {
    const EXPECTED_ALICE_PUB: [u8; 32] = [
        123, 78, 144, 155, 190, 127, 254, 68, 196, 101, 162, 32, 3, 125, 96, 142, 227, 88, 151,
        211, 30, 249, 114, 240, 127, 116, 137, 44, 176, 247, 63, 19,
    ];
    const EXPECTED_BOB_PUB: [u8; 32] = [
        15, 170, 104, 78, 210, 136, 103, 185, 127, 74, 106, 45, 238, 93, 248, 206, 151, 78, 118,
        183, 1, 142, 63, 34, 161, 196, 207, 38, 120, 87, 15, 32,
    ];
    // HandshakeInit (148 bytes) generated on Little-Endian x86_64 from StaticSecret([0x11; 32])
    // to StaticSecret([0x22; 32]).
    const LE_HANDSHAKE_INIT: [u8; 148] = [
        1, 0, 0, 0, 1, 1, 0, 0, 31, 26, 139, 111, 58, 231, 107, 136, 101, 88, 232, 39, 40, 143,
        219, 95, 152, 101, 179, 200, 140, 179, 54, 89, 94, 153, 67, 164, 30, 207, 129, 117, 229,
        66, 146, 61, 65, 135, 20, 72, 217, 127, 173, 247, 78, 216, 198, 204, 190, 195, 17, 209,
        245, 241, 68, 4, 251, 105, 212, 49, 94, 182, 177, 61, 255, 104, 218, 27, 188, 93, 69, 21,
        236, 114, 57, 233, 184, 56, 139, 249, 32, 26, 90, 5, 49, 92, 86, 62, 116, 149, 12, 150,
        234, 226, 98, 139, 59, 22, 87, 17, 143, 210, 120, 244, 156, 102, 95, 149, 174, 142, 224,
        163, 117, 222, 100, 62, 243, 107, 168, 131, 161, 170, 72, 62, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];

    let alice_priv = StaticSecret::from([0x11u8; 32]);
    let alice_pub = PublicKey::from(&alice_priv);
    if alice_pub.as_bytes() != &EXPECTED_ALICE_PUB {
        return Err("X25519 Alice public key mismatch against Little-Endian vector".to_owned());
    }

    let bob_priv = StaticSecret::from([0x22u8; 32]);
    let bob_pub = PublicKey::from(&bob_priv);
    if bob_pub.as_bytes() != &EXPECTED_BOB_PUB {
        return Err("X25519 Bob public key mismatch against Little-Endian vector".to_owned());
    }

    let mut bob = Tunn::new(bob_priv, alice_pub, None, None, 2, None);
    let mut dst = [0u8; 256];
    match bob.decapsulate(None, &LE_HANDSHAKE_INIT, &mut dst) {
        TunnResult::WriteToNetwork(resp) if resp.len() == 92 => Ok(()),
        other => Err(format!(
            "cross-endian HandshakeInit decapsulation failed: {other:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_and_parse_roundtrip() {
        let (priv_b64, pub_b64) = generate_keypair_base64();
        let secret = parse_private_key(&priv_b64).unwrap();
        let parsed_pub = parse_public_key(&pub_b64).unwrap();
        assert_eq!(public_key_base64(&secret), pub_b64);
        assert_eq!(PublicKey::from(&secret).as_bytes(), parsed_pub.as_bytes());
    }

    #[test]
    fn reject_invalid_length_key() {
        assert!(decode_key32("AAAA").is_err());
        assert!(decode_key32("not!valid!base64").is_err());
    }

    #[test]
    fn cross_endian_wireguard_vector_passes() {
        verify_cross_endian_wireguard_vector().unwrap();
    }
}
