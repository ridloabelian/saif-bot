use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Domain-level validation errors shared across all `saif-bot` crates.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("unknown harness kind: '{0}'")]
    UnknownHarness(String),
    #[error("unknown account state: '{0}'")]
    UnknownAccountState(String),
    #[error("unknown inbox state: '{0}'")]
    UnknownInboxState(String),
    #[error("unknown node status: '{0}'")]
    UnknownNodeStatus(String),
    #[error("unknown thread mode: '{0}'")]
    UnknownThreadMode(String),
    #[error("unknown approval kind: '{0}'")]
    UnknownApprovalKind(String),
    #[error("quota bucket '{bucket_id}' has invalid remaining_fraction: {value}")]
    InvalidQuotaFraction { bucket_id: String, value: String },
}

/// Supported autonomous coding agent harnesses orchestrated by `saif-bot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Agy,
    Claude,
    Codex,
    SaifAcp,
}

impl HarnessKind {
    /// Canonical storage string used in SQLite and JSON contracts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::SaifAcp => "saif_acp",
        }
    }

    /// Host binary name resolved for this harness.
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::SaifAcp => "saif-acp",
        }
    }

    /// Conservative baseline RSS footprint (MiB) before per-session MCP overhead.
    pub fn base_rss_mb(self, slim: bool) -> u64 {
        match self {
            Self::Agy if slim => 320,
            Self::Agy => 500,
            Self::Claude => 350,
            Self::Codex => 220,
            Self::SaifAcp => 25,
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HarnessKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "agy" => Ok(Self::Agy),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "saif-acp" | "saif_acp" | "saif" => Ok(Self::SaifAcp),
            other => Err(DomainError::UnknownHarness(other.to_string())),
        }
    }
}

/// Attention state of a managed thread shown in the operator Inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxState {
    NeedsYou,
    Working,
    Done,
    Idle,
}

impl InboxState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NeedsYou => "needs_you",
            Self::Working => "working",
            Self::Done => "done",
            Self::Idle => "idle",
        }
    }
}

impl fmt::Display for InboxState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InboxState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "needs_you" | "needs-you" => Ok(Self::NeedsYou),
            "working" => Ok(Self::Working),
            "done" => Ok(Self::Done),
            "idle" => Ok(Self::Idle),
            other => Err(DomainError::UnknownInboxState(other.to_string())),
        }
    }
}

/// Lifecycle state of an isolated account capsule in the fallback state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    Active,
    SoftLimited,
    ParkedCooldown,
    AuthExpired,
    Disabled,
}

impl AccountState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SoftLimited => "soft_limited",
            Self::ParkedCooldown => "parked_cooldown",
            Self::AuthExpired => "auth_expired",
            Self::Disabled => "disabled",
        }
    }

    pub fn is_routable(self) -> bool {
        matches!(self, Self::Active | Self::SoftLimited)
    }
}

impl fmt::Display for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "soft_limited" | "soft-limited" => Ok(Self::SoftLimited),
            "parked_cooldown" | "parked-cooldown" => Ok(Self::ParkedCooldown),
            "auth_expired" | "auth-expired" => Ok(Self::AuthExpired),
            "disabled" => Ok(Self::Disabled),
            other => Err(DomainError::UnknownAccountState(other.to_string())),
        }
    }
}

/// Reachability and health state of a Tailscale mesh node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Online,
    Degraded,
    Offline,
}

impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }
}

impl fmt::Display for NodeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "online" => Ok(Self::Online),
            "degraded" => Ok(Self::Degraded),
            "offline" => Ok(Self::Offline),
            other => Err(DomainError::UnknownNodeStatus(other.to_string())),
        }
    }
}

/// UI interaction mode for an active thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadMode {
    Chat,
    Terminal,
}

impl ThreadMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Terminal => "terminal",
        }
    }
}

impl fmt::Display for ThreadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThreadMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "chat" => Ok(Self::Chat),
            "terminal" => Ok(Self::Terminal),
            other => Err(DomainError::UnknownThreadMode(other.to_string())),
        }
    }
}

/// High-risk action classes gated by `ApprovalBroker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    ToolExec,
    GitPush,
    PrCreate,
    MoveThread,
}

impl ApprovalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolExec => "tool_exec",
            Self::GitPush => "git_push",
            Self::PrCreate => "pr_create",
            Self::MoveThread => "move_thread",
        }
    }
}

impl fmt::Display for ApprovalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tool_exec" | "tool-exec" => Ok(Self::ToolExec),
            "git_push" | "git-push" => Ok(Self::GitPush),
            "pr_create" | "pr-create" => Ok(Self::PrCreate),
            "move_thread" | "move-thread" => Ok(Self::MoveThread),
            other => Err(DomainError::UnknownApprovalKind(other.to_string())),
        }
    }
}

/// Operator verdict on an interactive approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

/// Normalized quota bucket extracted from `agy usage --json` or ACP `/usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucket {
    pub group_name: String,
    pub bucket_id: String,
    pub bucket_name: String,
    pub window_label: String,
    pub remaining_fraction: f64,
    pub reset_time: Option<String>,
}

impl QuotaBucket {
    /// Reject non-finite (`NaN`/`Inf`) or out-of-range fractions before persisting or routing.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !self.remaining_fraction.is_finite() || !(0.0..=1.0).contains(&self.remaining_fraction) {
            return Err(DomainError::InvalidQuotaFraction {
                bucket_id: self.bucket_id.clone(),
                value: self.remaining_fraction.to_string(),
            });
        }
        Ok(())
    }
}

/// Capacity snapshot for a node in the Tailscale fleet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub node_id: String,
    pub hostname: String,
    pub magic_dns: String,
    pub tailscale_ip: String,
    pub os: String,
    pub total_ram_mb: u64,
    pub avail_ram_mb: u64,
    pub active_sessions: u32,
    pub max_sessions: u32,
    pub status: NodeStatus,
    pub last_heartbeat_at: i64,
}

/// Persisted capsule state for an isolated `LoginProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginProfileRecord {
    pub profile_id: String,
    pub harness: HarnessKind,
    pub label: String,
    pub node_id: String,
    pub capsule_dir: String,
    pub priority_rank: i32,
    pub max_concurrent: u32,
    pub active_leases: u32,
    pub state: AccountState,
    pub cooldown_until: Option<i64>,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

/// Compact thread descriptor pushed in `inbox.snapshot` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub thread_id: String,
    pub title: String,
    pub repo_root: String,
    pub worktree_path: String,
    pub branch_name: String,
    pub owner_node_id: String,
    pub active_profile_id: Option<String>,
    pub harness: HarnessKind,
    pub inbox_state: InboxState,
    pub mode_preference: ThreadMode,
    pub updated_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_kind_roundtrip_and_footprint() {
        for (raw, expected) in [
            ("agy", HarnessKind::Agy),
            ("claude", HarnessKind::Claude),
            ("codex", HarnessKind::Codex),
            ("saif-acp", HarnessKind::SaifAcp),
            ("saif_acp", HarnessKind::SaifAcp),
        ] {
            let parsed = HarnessKind::from_str(raw).expect("parse harness");
            assert_eq!(parsed, expected);
        }
        assert_eq!(HarnessKind::Agy.base_rss_mb(false), 500);
        assert_eq!(HarnessKind::Agy.base_rss_mb(true), 320);
        assert_eq!(HarnessKind::SaifAcp.base_rss_mb(false), 25);
        assert!(HarnessKind::from_str("unknown").is_err());
    }

    #[test]
    fn quota_bucket_rejects_non_finite_and_out_of_range() {
        let valid = QuotaBucket {
            group_name: "Gemini Models".into(),
            bucket_id: "gemini-5h".into(),
            bucket_name: "Five Hour Limit Remaining".into(),
            window_label: "5h".into(),
            remaining_fraction: 0.517,
            reset_time: None,
        };
        assert!(valid.validate().is_ok());

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            let mut b = valid.clone();
            b.remaining_fraction = bad;
            assert!(b.validate().is_err());
        }
    }
}
