//! Pure-Rust WASM-compatible domain models, config, redaction, RPC contracts, and VT100 grid.

pub mod config;
pub mod domain;
pub mod redact;
pub mod rpc;
pub mod terminal;

#[cfg(not(target_arch = "wasm32"))]
pub use config::{atomic_write_bytes, load_or_default_config, resolve_home_dir};
pub use config::{ConfigError, FallbackChainPolicy, GuardConfig, SaifBotConfig};
pub use domain::{
    AccountState, ApprovalDecision, ApprovalKind, DomainError, HarnessKind, InboxState,
    LoginProfileRecord, NodeSnapshot, NodeStatus, QuotaBucket, ThreadMode, ThreadSummary,
};
pub use redact::{is_forbidden_migration_path, redact_sensitive_text};
pub use rpc::{DiffAnnotationPayload, GitActionKind, WsClientFrame, WsServerEvent};
pub use terminal::{format_resize_frame, parse_resize_frame, TerminalScreenBuffer};
