//! HTTPS signaling client for the Cloudflare Workers + KV API.
//!
//! Uses `ureq` with `rustls` backed by `ring` (the same crypto crate already used by
//! `boringtun`) and bundled `webpki-roots`, so the binary has zero external OpenSSL
//! dependency on NetBSD.

use std::net::SocketAddr;
use std::sync::Once;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

static INSTALL_RUSTLS_PROVIDER: Once = Once::new();

/// Builds a `ureq::Agent` configured with `rustls` (`ring` provider) and bundled `webpki-roots`.
pub fn build_https_agent(timeout: Duration) -> Agent {
    INSTALL_RUSTLS_PROVIDER.call_once(|| {
        // Intentionally use `ring` (already compiled for boringtun and verified on 32-bit
        // Big-Endian PowerPC) instead of `aws-lc-rs`.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .build();

    Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build()
        .into()
}

#[derive(Debug, Serialize)]
struct RegisterRequest<'a> {
    public_key: &'a str,
    endpoint: String,
}

#[derive(Debug, Deserialize)]
pub struct PeerRecord {
    pub public_key: String,
    pub endpoint: String,
    pub updated_at: u64,
}

/// HTTP(S) client for registering our STUN endpoint and resolving our peer's endpoint.
pub struct SignalingClient {
    agent: Agent,
    base_url: String,
    token: String,
}

impl SignalingClient {
    /// Creates a new signaling client targeting `base_url` with Bearer authentication.
    pub fn new(base_url: String, token: String, timeout: Duration) -> Self {
        Self {
            agent: build_https_agent(timeout),
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
        }
    }

    /// Registers `(public_key, endpoint)` via `POST /register`.
    pub fn register(&self, public_key: &str, endpoint: SocketAddr) -> Result<PeerRecord, String> {
        let url = format!("{}/register", self.base_url);
        let payload = RegisterRequest {
            public_key,
            endpoint: endpoint.to_string(),
        };

        let mut resp = self
            .agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", self.token))
            .send_json(&payload)
            .map_err(|e| format!("POST {url} failed: {e}"))?;

        let status = resp.status().as_u16();
        if status != 200 {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(format!("POST {url} returned HTTP {status}: {body}"));
        }

        resp.body_mut()
            .read_json::<PeerRecord>()
            .map_err(|e| format!("failed to decode /register response: {e}"))
    }

    /// Looks up a peer's registered endpoint via `GET /peer?public_key=...`.
    ///
    /// Returns `Ok(None)` if the peer has not registered yet (HTTP 404).
    pub fn fetch_peer(&self, peer_public_key: &str) -> Result<Option<(SocketAddr, u64)>, String> {
        let encoded_key = percent_encode_query(peer_public_key);
        let url = format!("{}/peer?public_key={encoded_key}", self.base_url);

        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &format!("Bearer {}", self.token))
            .call()
            .map_err(|e| format!("GET {url} failed: {e}"))?;

        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(format!("GET {url} returned HTTP {status}: {body}"));
        }

        let record: PeerRecord = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("failed to decode /peer response: {e}"))?;
        if record.public_key != peer_public_key {
            return Err(format!(
                "signaling /peer returned mismatched public_key '{}'",
                record.public_key
            ));
        }
        let addr: SocketAddr = record
            .endpoint
            .parse()
            .map_err(|e| format!("invalid peer endpoint '{}': {e}", record.endpoint))?;
        Ok(Some((addr, record.updated_at)))
    }
}

/// Percent-encodes a query parameter value per RFC 3986 (ensures Base64 `+`, `/`, `=` are safe).
pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encodes_base64_special_chars() {
        let key = "CCq+fEkc8V9h5Gn62mPFXWhB3dPT9AEMFOlNgq5ugBA=";
        let encoded = percent_encode_query(key);
        assert_eq!(encoded, "CCq%2BfEkc8V9h5Gn62mPFXWhB3dPT9AEMFOlNgq5ugBA%3D");
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('='));

        assert_eq!(percent_encode_query("a/b+c=d"), "a%2Fb%2Bc%3Dd");
    }
}
