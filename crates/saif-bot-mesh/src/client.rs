use crate::auth::{
    sign_mesh_request, NodeIdentityKey, HEADER_NODE, HEADER_NODE_PUBKEY, HEADER_NODE_SIG,
    HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use crate::error::MeshError;
use crate::protocol::{
    DelegateTaskRequest, DelegateTaskResponse, MeshPingResponse, MoveAbortRequest,
    MoveAbortResponse, MoveCommitResponse, MovePrepareRequest, MovePrepareResponse,
};
use crate::server::{normalize_mesh_base_url, HEADER_MIGRATION_ID, HEADER_PATCH_SHA256};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;

/// Authenticated HTTP client for `saif-bot-mesh` RPC calls over Tailscale WireGuard.
pub struct MeshClient {
    http: Client,
    pub node_id: String,
    pub cluster_secret: String,
    pub node_key: Option<NodeIdentityKey>,
}

impl MeshClient {
    pub fn new(
        node_id: impl Into<String>,
        cluster_secret: impl Into<String>,
        node_key: Option<NodeIdentityKey>,
    ) -> Result<Self, MeshError> {
        let http = Client::builder().timeout(Duration::from_secs(30)).build()?;
        Ok(Self {
            http,
            node_id: node_id.into(),
            cluster_secret: cluster_secret.into(),
            node_key,
        })
    }

    pub async fn ping(&self, addr_or_url: &str) -> Result<MeshPingResponse, MeshError> {
        self.send_signed("GET", addr_or_url, "/mesh/v1/ping", Vec::new(), None)
            .await
    }

    pub async fn delegate_task(
        &self,
        addr_or_url: &str,
        req: &DelegateTaskRequest,
    ) -> Result<DelegateTaskResponse, MeshError> {
        let body = serde_json::to_vec(req)?;
        let mut extra = HeaderMap::new();
        extra.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.send_signed("POST", addr_or_url, "/mesh/v1/delegate", body, Some(extra))
            .await
    }

    pub async fn move_prepare(
        &self,
        addr_or_url: &str,
        req: &MovePrepareRequest,
    ) -> Result<MovePrepareResponse, MeshError> {
        let body = serde_json::to_vec(req)?;
        let mut extra = HeaderMap::new();
        extra.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.send_signed(
            "POST",
            addr_or_url,
            "/mesh/v1/move/prepare",
            body,
            Some(extra),
        )
        .await
    }

    pub async fn move_transfer(
        &self,
        addr_or_url: &str,
        migration_id: &str,
        patch_sha256: &str,
        bundle_bytes: Vec<u8>,
    ) -> Result<MoveCommitResponse, MeshError> {
        let mut extra = HeaderMap::new();
        extra.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        extra.insert(
            HeaderName::from_static(HEADER_MIGRATION_ID),
            HeaderValue::from_str(migration_id)
                .map_err(|e| MeshError::Crypto(format!("invalid migration header: {e}")))?,
        );
        extra.insert(
            HeaderName::from_static(HEADER_PATCH_SHA256),
            HeaderValue::from_str(patch_sha256)
                .map_err(|e| MeshError::Crypto(format!("invalid sha header: {e}")))?,
        );
        self.send_signed(
            "POST",
            addr_or_url,
            "/mesh/v1/move/transfer",
            bundle_bytes,
            Some(extra),
        )
        .await
    }

    pub async fn move_abort(
        &self,
        addr_or_url: &str,
        req: &MoveAbortRequest,
    ) -> Result<MoveAbortResponse, MeshError> {
        let body = serde_json::to_vec(req)?;
        let mut extra = HeaderMap::new();
        extra.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.send_signed(
            "POST",
            addr_or_url,
            "/mesh/v1/move/abort",
            body,
            Some(extra),
        )
        .await
    }

    async fn send_signed<T: DeserializeOwned>(
        &self,
        method: &str,
        addr_or_url: &str,
        path: &str,
        body: Vec<u8>,
        extra_headers: Option<HeaderMap>,
    ) -> Result<T, MeshError> {
        let now = Utc::now().timestamp();
        let signed = sign_mesh_request(
            method,
            path,
            &self.node_id,
            &self.cluster_secret,
            self.node_key.as_ref(),
            now,
            None,
            &body,
        );

        let base = normalize_mesh_base_url(addr_or_url);
        let url = format!("{base}{path}");

        let mut headers = extra_headers.unwrap_or_default();
        headers.insert(
            HeaderName::from_static(HEADER_NODE),
            HeaderValue::from_str(&signed.node_id).map_err(|e| MeshError::Crypto(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_TIMESTAMP),
            HeaderValue::from_str(&signed.timestamp.to_string())
                .map_err(|e| MeshError::Crypto(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_NONCE),
            HeaderValue::from_str(&signed.nonce).map_err(|e| MeshError::Crypto(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_SIGNATURE),
            HeaderValue::from_str(&signed.hmac_signature_hex)
                .map_err(|e| MeshError::Crypto(e.to_string()))?,
        );
        if let Some(pk) = &signed.node_pubkey_b64 {
            headers.insert(
                HeaderName::from_static(HEADER_NODE_PUBKEY),
                HeaderValue::from_str(pk).map_err(|e| MeshError::Crypto(e.to_string()))?,
            );
        }
        if let Some(nsig) = &signed.node_sig_b64 {
            headers.insert(
                HeaderName::from_static(HEADER_NODE_SIG),
                HeaderValue::from_str(nsig).map_err(|e| MeshError::Crypto(e.to_string()))?,
            );
        }

        let req = match method {
            "GET" => self.http.get(&url),
            "POST" => self.http.post(&url).body(body),
            other => {
                return Err(MeshError::Crypto(format!("unsupported method: {other}")));
            }
        };
        let resp = req.headers(headers).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .unwrap_or(text);
            return Err(MeshError::RemoteRejected {
                status: status.as_u16(),
                message: msg,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }
}
