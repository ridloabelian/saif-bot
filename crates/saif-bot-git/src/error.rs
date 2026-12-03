use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GitError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("git command `{cmd}` failed: {stderr}")]
    CommandFailed { cmd: String, stderr: String },
    #[error("path is not inside a valid git repository: {0}")]
    NotGitRepo(PathBuf),
    #[error("no available port block in allocator range")]
    NoAvailablePort,
    #[error("migration bundle size {bytes} bytes exceeds hard limit {max_bytes} bytes")]
    BundleTooLarge { bytes: usize, max_bytes: usize },
    #[error("refused migration bundle containing unredacted secret pattern: {detail}")]
    SecretDetectedInPatch { detail: String },
    #[error("refused forbidden path in git operation or bundle: {0}")]
    ForbiddenBundleEntry(String),
    #[error("bundle SHA-256 mismatch (expected {expected}, got {actual})")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("base commit SHA mismatch (expected {expected}, got {actual})")]
    BaseCommitMismatch { expected: String, actual: String },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
