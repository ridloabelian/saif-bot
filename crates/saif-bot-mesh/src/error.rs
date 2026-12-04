use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MeshError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("vault error: {0}")]
    Vault(#[from] saif_bot_vault::VaultError),
    #[error("git error: {0}")]
    Git(#[from] saif_bot_git::GitError),
    #[error("guard error: {0}")]
    Guard(#[from] saif_bot_runtime::GuardError),
    #[error("`tailscale status --json` failed: {0}")]
    TailscaleCommandFailed(String),
    #[error("invalid or unsafe mesh bind address '{addr}': {reason}")]
    InvalidBindAddress { addr: String, reason: String },
    #[error("unauthorized mesh request: {0}")]
    Unauthorized(String),
    #[error("replayed mesh request nonce detected: {0}")]
    ReplayDetected(String),
    #[error("mesh request timestamp skew exceeded (±{max_skew_secs}s): delta={delta_secs}s")]
    TimestampSkew { max_skew_secs: i64, delta_secs: i64 },
    #[error("thread '{thread_id}' is already migrated to node '{to_node_id}'")]
    AlreadyMigrated {
        thread_id: String,
        to_node_id: String,
    },
    #[error("thread '{0}' not found")]
    ThreadNotFound(String),
    #[error("remote peer rejected request ({status}): {message}")]
    RemoteRejected { status: u16, message: String },
    #[error("backpressure on node: {0}")]
    Backpressure(String),
    #[error("base commit '{commit}' is unavailable in repo '{repo}'")]
    BaseCommitUnavailable { repo: String, commit: String },
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("migration bundle exceeds hard 50 MiB limit ({bytes} >= {max_bytes})")]
    BundleTooLarge { bytes: usize, max_bytes: usize },
    #[error("invalid configuration or repo path: {0}")]
    InvalidPath(PathBuf),
}
