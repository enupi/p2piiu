//! WireGuard X25519 key generation and Base64 encoding/decoding helpers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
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
}
