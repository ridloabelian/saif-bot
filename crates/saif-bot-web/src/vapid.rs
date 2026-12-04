use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use reqwest::Client;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use saif_bot_vault::PushSubscriptionRecord;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use url::Url;

const DEFAULT_RECORD_SIZE: u32 = 4096;

#[derive(Debug, Error)]
pub enum VapidError {
    #[error("invalid VAPID or subscription key encoding: {0}")]
    InvalidKey(String),
    #[error("invalid Web Push endpoint URL: {0}")]
    InvalidEndpoint(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("HTTP push delivery error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("push service rejected delivery with HTTP {status}: {body}")]
    RemoteStatus { status: u16, body: String },
}

#[derive(Debug, Clone, Copy)]
struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// P-256 ECDSA keypair & subject identity used for RFC 8292 VAPID JWT signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VapidKeys {
    pub public_key_b64url: String,
    pub private_pkcs8_b64url: String,
    pub subject: String,
}

impl VapidKeys {
    pub fn generate(subject: impl Into<String>) -> Result<Self, VapidError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| VapidError::Crypto("P-256 key generation failed".into()))?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| VapidError::Crypto("PKCS#8 validation failed".into()))?;
        Ok(Self {
            public_key_b64url: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            private_pkcs8_b64url: URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
            subject: subject.into(),
        })
    }

    pub fn from_encoded(
        public_key_b64url: String,
        private_pkcs8_b64url: String,
        subject: String,
    ) -> Result<Self, VapidError> {
        let keys = Self {
            public_key_b64url,
            private_pkcs8_b64url,
            subject,
        };
        let _ = keys.signing_pair()?;
        Ok(keys)
    }

    fn signing_pair(&self) -> Result<EcdsaKeyPair, VapidError> {
        let rng = SystemRandom::new();
        let pkcs8_bytes = URL_SAFE_NO_PAD
            .decode(self.private_pkcs8_b64url.as_bytes())
            .map_err(|e| VapidError::InvalidKey(e.to_string()))?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
            .map_err(|_| VapidError::InvalidKey("invalid P-256 PKCS#8 private key".into()))
    }

    /// Construct RFC 8292 `Authorization: vapid t=<ES256 JWT>, k=<base64url public key>`.
    pub fn sign_authorization_header(
        &self,
        endpoint: &str,
        ttl_secs: u64,
        now_epoch: i64,
    ) -> Result<String, VapidError> {
        let parsed = Url::parse(endpoint)
            .map_err(|e| VapidError::InvalidEndpoint(format!("{endpoint}: {e}")))?;
        let scheme = parsed.scheme();
        let host = parsed
            .host_str()
            .ok_or_else(|| VapidError::InvalidEndpoint(endpoint.to_string()))?;
        let aud = match parsed.port() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        };

        let exp =
            now_epoch.saturating_add(i64::try_from(ttl_secs.clamp(60, 86400)).unwrap_or(3600));
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims_json = json!({
            "aud": aud,
            "exp": exp,
            "sub": self.subject,
        });
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let pair = self.signing_pair()?;
        let rng = SystemRandom::new();
        let sig = pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| VapidError::Crypto("ECDSA ES256 sign failed".into()))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

        Ok(format!(
            "vapid t={signing_input}.{sig_b64}, k={}",
            self.public_key_b64url
        ))
    }
}

/// Encrypt a Web Push payload using RFC 8291 (`aes128gcm`, P-256 ECDH + HKDF-SHA256 + AES-128-GCM).
pub fn encrypt_rfc8291_aes128gcm(
    ua_p256dh_b64url: &str,
    auth_secret_b64url: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, VapidError> {
    let ua_public = URL_SAFE_NO_PAD
        .decode(ua_p256dh_b64url.as_bytes())
        .map_err(|e| VapidError::InvalidKey(format!("p256dh decode: {e}")))?;
    if ua_public.len() != 65 || ua_public[0] != 0x04 {
        return Err(VapidError::InvalidKey(
            "UA p256dh must be 65-byte uncompressed P-256 point".into(),
        ));
    }

    let auth_secret = URL_SAFE_NO_PAD
        .decode(auth_secret_b64url.as_bytes())
        .map_err(|e| VapidError::InvalidKey(format!("auth_secret decode: {e}")))?;
    if auth_secret.len() != 16 {
        return Err(VapidError::InvalidKey(
            "UA auth secret must be 16 bytes".into(),
        ));
    }

    let rng = SystemRandom::new();
    let mut salt_bytes = [0u8; 16];
    rng.fill(&mut salt_bytes)
        .map_err(|_| VapidError::Crypto("random salt failed".into()))?;

    let as_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| VapidError::Crypto("ephemeral P-256 keygen failed".into()))?;
    let as_public = as_priv
        .compute_public_key()
        .map_err(|_| VapidError::Crypto("compute ephemeral public key failed".into()))?;
    let as_public_bytes = as_public.as_ref().to_vec();

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &ua_public);
    let shared_secret = agree_ephemeral(as_priv, &peer_pub, |secret| secret.to_vec())
        .map_err(|_| VapidError::Crypto("ECDH agreement failed".into()))?;

    let (cek, nonce_bytes) = derive_rfc8291_key_and_nonce(
        &auth_secret,
        &shared_secret,
        &ua_public,
        &as_public_bytes,
        &salt_bytes,
    )?;

    let mut in_out = Vec::with_capacity(plaintext.len() + 1 + 16);
    in_out.extend_from_slice(plaintext);
    in_out.push(0x02); // Final record delimiter per RFC 8188 Section 2.

    let unbound = UnboundKey::new(&AES_128_GCM, &cek)
        .map_err(|_| VapidError::Crypto("AES-128-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| VapidError::Crypto("AES-128-GCM seal failed".into()))?;

    let mut frame = Vec::with_capacity(16 + 4 + 1 + as_public_bytes.len() + in_out.len());
    frame.extend_from_slice(&salt_bytes);
    frame.extend_from_slice(&DEFAULT_RECORD_SIZE.to_be_bytes());
    frame.push(u8::try_from(as_public_bytes.len()).unwrap_or(65));
    frame.extend_from_slice(&as_public_bytes);
    frame.extend_from_slice(&in_out);
    Ok(frame)
}

pub(crate) fn derive_rfc8291_key_and_nonce(
    auth_secret: &[u8],
    shared_secret: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    salt_bytes: &[u8; 16],
) -> Result<([u8; 16], [u8; 12]), VapidError> {
    let prk_key = Salt::new(HKDF_SHA256, auth_secret).extract(shared_secret);
    let mut key_info = Vec::with_capacity(14 + ua_public.len() + as_public.len());
    key_info.extend_from_slice(b"WebPush: info\x00");
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(as_public);

    let mut ikm = [0u8; 32];
    prk_key
        .expand(&[&key_info], HkdfLen(32))
        .and_then(|okm| okm.fill(&mut ikm))
        .map_err(|_| VapidError::Crypto("HKDF IKM expansion failed".into()))?;

    let prk = Salt::new(HKDF_SHA256, salt_bytes).extract(&ikm);
    let mut cek = [0u8; 16];
    prk.expand(&[b"Content-Encoding: aes128gcm\x00"], HkdfLen(16))
        .and_then(|okm| okm.fill(&mut cek))
        .map_err(|_| VapidError::Crypto("HKDF CEK expansion failed".into()))?;

    let mut nonce = [0u8; 12];
    prk.expand(&[b"Content-Encoding: nonce\x00"], HkdfLen(12))
        .and_then(|okm| okm.fill(&mut nonce))
        .map_err(|_| VapidError::Crypto("HKDF nonce expansion failed".into()))?;

    Ok((cek, nonce))
}

/// Asynchronous HTTP Web Push client using `rustls` and RFC 8291/8292.
#[derive(Debug, Clone)]
pub struct VapidPushClient {
    http: Client,
    keys: VapidKeys,
}

impl VapidPushClient {
    pub fn new(keys: VapidKeys) -> Result<Self, VapidError> {
        let http = Client::builder().build()?;
        Ok(Self { http, keys })
    }

    pub fn keys(&self) -> &VapidKeys {
        &self.keys
    }

    pub async fn send_notification(
        &self,
        sub: &PushSubscriptionRecord,
        payload: &Value,
        ttl_secs: u64,
    ) -> Result<(), VapidError> {
        let payload_bytes = payload.to_string().into_bytes();
        let body = encrypt_rfc8291_aes128gcm(&sub.p256dh, &sub.auth_secret, &payload_bytes)?;
        let auth_header =
            self.keys
                .sign_authorization_header(&sub.endpoint, ttl_secs, Utc::now().timestamp())?;

        let resp = self
            .http
            .post(&sub.endpoint)
            .header("Authorization", auth_header)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("TTL", ttl_secs.to_string())
            .body(body)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(VapidError::RemoteStatus {
                status: status.as_u16(),
                body: err_body,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{UnparsedPublicKey as SigPublicKey, ECDSA_P256_SHA256_FIXED};

    #[test]
    fn generates_vapid_signs_es256_jwt_and_roundtrips_rfc8291_encryption() {
        let keys = VapidKeys::generate("mailto:admin@ridlo.id").unwrap();
        let header = keys
            .sign_authorization_header("https://web.push.apple.com/Q123", 3600, 1_700_000_000)
            .unwrap();
        assert!(header.starts_with("vapid t="));

        let token = header
            .strip_prefix("vapid t=")
            .unwrap()
            .split(", k=")
            .next()
            .unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2].as_bytes()).unwrap();
        let pub_bytes = URL_SAFE_NO_PAD
            .decode(keys.public_key_b64url.as_bytes())
            .unwrap();
        SigPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_bytes)
            .verify(signing_input.as_bytes(), &sig_bytes)
            .expect("valid ES256 VAPID signature");

        // Full RFC 8291 decrypt roundtrip
        let rng = SystemRandom::new();
        let ua_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let ua_pub = ua_priv.compute_public_key().unwrap();
        let ua_pub_b64 = URL_SAFE_NO_PAD.encode(ua_pub.as_ref());
        let auth_secret = [7u8; 16];
        let auth_b64 = URL_SAFE_NO_PAD.encode(auth_secret);

        let plaintext = br#"{"title":"NeedsYou","thread_id":"thr-1"}"#;
        let encrypted = encrypt_rfc8291_aes128gcm(&ua_pub_b64, &auth_b64, plaintext).unwrap();

        let salt: [u8; 16] = encrypted[0..16].try_into().unwrap();
        let idlen = usize::from(encrypted[20]);
        assert_eq!(idlen, 65);
        let as_pub = &encrypted[21..21 + idlen];
        let mut ciphertext = encrypted[21 + idlen..].to_vec();

        let shared = agree_ephemeral(ua_priv, &UnparsedPublicKey::new(&ECDH_P256, as_pub), |s| {
            s.to_vec()
        })
        .unwrap();
        let (cek, nonce_bytes) =
            derive_rfc8291_key_and_nonce(&auth_secret, &shared, ua_pub.as_ref(), as_pub, &salt)
                .unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).unwrap());
        let plain_padded = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::empty(),
                &mut ciphertext,
            )
            .unwrap();
        assert_eq!(plain_padded.last(), Some(&0x02));
        assert_eq!(&plain_padded[..plain_padded.len() - 1], plaintext);
    }
}
