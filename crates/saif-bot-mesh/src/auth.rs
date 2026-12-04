use crate::error::MeshError;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;

pub const HEADER_NODE: &str = "x-saif-node";
pub const HEADER_TIMESTAMP: &str = "x-saif-timestamp";
pub const HEADER_NONCE: &str = "x-saif-nonce";
pub const HEADER_SIGNATURE: &str = "x-saif-signature";
pub const HEADER_NODE_PUBKEY: &str = "x-saif-node-pubkey";
pub const HEADER_NODE_SIG: &str = "x-saif-node-sig";

pub const DEFAULT_MAX_SKEW_SECS: i64 = 30;

/// Per-node Ed25519 identity keypair backed purely by `ring::signature`.
pub struct NodeIdentityKey {
    pair: Ed25519KeyPair,
}

impl NodeIdentityKey {
    pub fn generate() -> Result<(Self, String), MeshError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| MeshError::Crypto("failed generating Ed25519 PKCS#8 keypair".into()))?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| MeshError::Crypto("failed loading generated Ed25519 keypair".into()))?;
        Ok((Self { pair }, URL_SAFE_NO_PAD.encode(pkcs8.as_ref())))
    }

    pub fn from_pkcs8_b64(pkcs8_b64: &str) -> Result<Self, MeshError> {
        let raw = URL_SAFE_NO_PAD
            .decode(pkcs8_b64.trim().as_bytes())
            .map_err(|e| MeshError::Crypto(format!("invalid Ed25519 PKCS#8 base64: {e}")))?;
        let pair = Ed25519KeyPair::from_pkcs8(&raw)
            .map_err(|_| MeshError::Crypto("invalid Ed25519 PKCS#8 key bytes".into()))?;
        Ok(Self { pair })
    }

    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())
    }

    pub fn sign_b64(&self, payload: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.pair.sign(payload).as_ref())
    }
}

/// Generate a high-entropy 32-byte hex cluster shared HMAC secret.
pub fn generate_cluster_secret() -> Result<String, MeshError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| MeshError::Crypto("SystemRandom failed for cluster secret".into()))?;
    Ok(hex::encode(buf))
}

#[derive(Debug, Clone)]
pub struct SignedMeshHeaders {
    pub node_id: String,
    pub timestamp: i64,
    pub nonce: String,
    pub hmac_signature_hex: String,
    pub node_pubkey_b64: Option<String>,
    pub node_sig_b64: Option<String>,
}

/// Compute SHA-256 hex digest using `ring::digest::SHA256`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    hex::encode(d.as_ref())
}

/// Canonical newline-delimited signing payload covering HTTP method, path, sender, timestamp,
/// nonce, and SHA-256 of raw request body.
pub fn canonical_signing_payload(
    method: &str,
    path: &str,
    node_id: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = sha256_hex(body);
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        node_id,
        timestamp,
        nonce,
        body_hash
    )
    .into_bytes()
}

/// Sign an outbound Mesh RPC request with cluster HMAC-SHA256 and optional Ed25519 node identity.
#[allow(clippy::too_many_arguments)]
pub fn sign_mesh_request(
    method: &str,
    path: &str,
    node_id: &str,
    cluster_secret: &str,
    node_key: Option<&NodeIdentityKey>,
    timestamp: i64,
    nonce_override: Option<&str>,
    body: &[u8],
) -> SignedMeshHeaders {
    let nonce = nonce_override
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let payload = canonical_signing_payload(method, path, node_id, timestamp, &nonce, body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, cluster_secret.as_bytes());
    let tag = hmac::sign(&key, &payload);
    let hmac_signature_hex = hex::encode(tag.as_ref());

    let (node_pubkey_b64, node_sig_b64) = match node_key {
        Some(k) => (Some(k.public_key_b64()), Some(k.sign_b64(&payload))),
        None => (None, None),
    };

    SignedMeshHeaders {
        node_id: node_id.to_string(),
        timestamp,
        nonce,
        hmac_signature_hex,
        node_pubkey_b64,
        node_sig_b64,
    }
}

/// Bounded in-memory nonce replay cache enforcing single-use nonces inside `±max_skew_secs`.
#[derive(Debug, Default)]
pub struct NonceReplayCache {
    seen: Mutex<HashMap<String, i64>>,
}

impl NonceReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(
        &self,
        node_id: &str,
        nonce: &str,
        timestamp: i64,
        now_epoch: i64,
        max_skew_secs: i64,
    ) -> Result<(), MeshError> {
        let retention = max_skew_secs.saturating_mul(2).max(60);
        let mut guard = self.seen.lock().expect("nonce cache mutex");
        guard.retain(|_, &mut ts| now_epoch.saturating_sub(ts) <= retention);

        let key = format!("{node_id}:{nonce}");
        if guard.contains_key(&key) {
            return Err(MeshError::ReplayDetected(key));
        }
        guard.insert(key, timestamp);
        Ok(())
    }
}

/// Verify HMAC-SHA256 + `±max_skew_secs` window + optional/pinned Ed25519 + nonce anti-replay.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_request(
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    cluster_secret: &str,
    trusted_node_pubkeys: &HashMap<String, String>,
    replay_cache: &NonceReplayCache,
    now_epoch: i64,
    max_skew_secs: i64,
) -> Result<String, MeshError> {
    let node_id = header_str(headers, HEADER_NODE)?;
    let ts_raw = header_str(headers, HEADER_TIMESTAMP)?;
    let timestamp: i64 = ts_raw
        .parse()
        .map_err(|_| MeshError::Unauthorized("invalid X-Saif-Timestamp".into()))?;
    let nonce = header_str(headers, HEADER_NONCE)?;
    let sig_hex = header_str(headers, HEADER_SIGNATURE)?;

    let delta = now_epoch.saturating_sub(timestamp);
    if delta.abs() > max_skew_secs {
        return Err(MeshError::TimestampSkew {
            max_skew_secs,
            delta_secs: delta,
        });
    }

    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|_| MeshError::Unauthorized("malformed hex signature".into()))?;
    let payload = canonical_signing_payload(method, path, node_id, timestamp, nonce, body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, cluster_secret.as_bytes());
    hmac::verify(&key, &payload, &sig_bytes)
        .map_err(|_| MeshError::Unauthorized("HMAC signature verification failed".into()))?;

    let pub_hdr = headers
        .get(HEADER_NODE_PUBKEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let node_sig_hdr = headers
        .get(HEADER_NODE_SIG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    if let Some(expected_pub) = trusted_node_pubkeys.get(node_id) {
        let supplied_pub = pub_hdr.ok_or_else(|| {
            MeshError::Unauthorized(format!(
                "missing Ed25519 pubkey header for node '{node_id}'"
            ))
        })?;
        if !constant_time_bytes_eq(supplied_pub.as_bytes(), expected_pub.as_bytes()) {
            return Err(MeshError::Unauthorized(format!(
                "untrusted Ed25519 public key for node '{node_id}'"
            )));
        }
        let sig_b64 = node_sig_hdr.ok_or_else(|| {
            MeshError::Unauthorized(format!(
                "missing Ed25519 signature header for node '{node_id}'"
            ))
        })?;
        verify_ed25519_b64(supplied_pub, sig_b64, &payload)?;
    } else if pub_hdr.is_some() || node_sig_hdr.is_some() {
        let supplied_pub = pub_hdr.ok_or_else(|| {
            MeshError::Unauthorized("Ed25519 signature supplied without pubkey".into())
        })?;
        let sig_b64 = node_sig_hdr.ok_or_else(|| {
            MeshError::Unauthorized("Ed25519 pubkey supplied without signature".into())
        })?;
        verify_ed25519_b64(supplied_pub, sig_b64, &payload)?;
    }

    replay_cache.check_and_record(node_id, nonce, timestamp, now_epoch, max_skew_secs)?;
    Ok(node_id.to_string())
}

fn verify_ed25519_b64(pub_b64: &str, sig_b64: &str, payload: &[u8]) -> Result<(), MeshError> {
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(pub_b64.as_bytes())
        .map_err(|_| MeshError::Unauthorized("malformed Ed25519 pubkey".into()))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| MeshError::Unauthorized("malformed Ed25519 signature".into()))?;
    let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
    verifier
        .verify(payload, &sig_bytes)
        .map_err(|_| MeshError::Unauthorized("Ed25519 signature verification failed".into()))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, MeshError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MeshError::Unauthorized(format!("missing required header '{name}'")))
}

fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let da = digest(&SHA256, a);
    let db = digest(&SHA256, b);
    let mut diff: u8 = 0;
    for (x, y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn to_header_map(h: &SignedMeshHeaders) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(HEADER_NODE, HeaderValue::from_str(&h.node_id).unwrap());
        map.insert(
            HEADER_TIMESTAMP,
            HeaderValue::from_str(&h.timestamp.to_string()).unwrap(),
        );
        map.insert(HEADER_NONCE, HeaderValue::from_str(&h.nonce).unwrap());
        map.insert(
            HEADER_SIGNATURE,
            HeaderValue::from_str(&h.hmac_signature_hex).unwrap(),
        );
        if let Some(pk) = &h.node_pubkey_b64 {
            map.insert(HEADER_NODE_PUBKEY, HeaderValue::from_str(pk).unwrap());
        }
        if let Some(sig) = &h.node_sig_b64 {
            map.insert(HEADER_NODE_SIG, HeaderValue::from_str(sig).unwrap());
        }
        map
    }

    #[test]
    fn signs_verifies_and_rejects_tampering_skew_and_replay() {
        let secret = generate_cluster_secret().unwrap();
        let (node_key, pkcs8) = NodeIdentityKey::generate().unwrap();
        let reloaded = NodeIdentityKey::from_pkcs8_b64(&pkcs8).unwrap();
        assert_eq!(reloaded.public_key_b64(), node_key.public_key_b64());

        let mut trusted = HashMap::new();
        trusted.insert("saif-group".to_string(), node_key.public_key_b64());
        let cache = NonceReplayCache::new();

        let now = 1_700_000_000;
        let body = br#"{"hello":"mesh"}"#;
        let signed = sign_mesh_request(
            "POST",
            "/mesh/v1/delegate",
            "saif-group",
            &secret,
            Some(&node_key),
            now,
            Some("nonce-abc"),
            body,
        );
        let headers = to_header_map(&signed);

        let sender = verify_signed_request(
            &headers,
            "POST",
            "/mesh/v1/delegate",
            body,
            &secret,
            &trusted,
            &cache,
            now + 5,
            DEFAULT_MAX_SKEW_SECS,
        )
        .unwrap();
        assert_eq!(sender, "saif-group");

        // Replay must fail immediately
        let replay = verify_signed_request(
            &headers,
            "POST",
            "/mesh/v1/delegate",
            body,
            &secret,
            &trusted,
            &cache,
            now + 6,
            DEFAULT_MAX_SKEW_SECS,
        )
        .unwrap_err();
        assert!(matches!(replay, MeshError::ReplayDetected(_)));

        // Tampered body must fail HMAC verification before touching nonce cache
        let signed2 = sign_mesh_request(
            "POST",
            "/mesh/v1/delegate",
            "saif-group",
            &secret,
            Some(&node_key),
            now,
            Some("nonce-tamper"),
            body,
        );
        let err_tamper = verify_signed_request(
            &to_header_map(&signed2),
            "POST",
            "/mesh/v1/delegate",
            br#"{"hello":"tampered"}"#,
            &secret,
            &trusted,
            &cache,
            now,
            DEFAULT_MAX_SKEW_SECS,
        )
        .unwrap_err();
        assert!(matches!(err_tamper, MeshError::Unauthorized(_)));

        // Clock skew > 30s must fail
        let signed_old = sign_mesh_request(
            "GET",
            "/mesh/v1/ping",
            "saif-group",
            &secret,
            Some(&node_key),
            now - 120,
            Some("nonce-old"),
            b"",
        );
        let err_skew = verify_signed_request(
            &to_header_map(&signed_old),
            "GET",
            "/mesh/v1/ping",
            b"",
            &secret,
            &trusted,
            &cache,
            now,
            DEFAULT_MAX_SKEW_SECS,
        )
        .unwrap_err();
        assert!(matches!(err_skew, MeshError::TimestampSkew { .. }));
    }
}
