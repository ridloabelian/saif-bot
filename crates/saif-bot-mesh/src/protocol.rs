use saif_bot_core::HarnessKind;
use saif_bot_git::PatchBundleMeta;
use saif_bot_runtime::{AdmissionDecision, HostMemorySnapshot};
use saif_bot_vault::{
    DiffAnnotationRecord, ThreadRecord, TurnEventSnapshotRecord, TurnSnapshotRecord,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshPingResponse {
    pub node_id: String,
    pub hostname: String,
    pub os: String,
    pub version: String,
    pub memory: HostMemorySnapshot,
    pub active_sessions: u32,
    pub max_sessions: u32,
    pub online_profiles: usize,
    pub warm_repos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateTaskRequest {
    pub parent_thread_id: Option<String>,
    pub title: String,
    pub repo_root: String,
    pub harness: HarnessKind,
    pub profile_id: Option<String>,
    pub prompt: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DelegateTaskResponse {
    pub node_id: String,
    pub thread_id: String,
    pub branch_name: String,
    pub worktree_path: String,
    pub allocated_port: u16,
    pub admission: AdmissionDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadMigrationSnapshot {
    pub thread: ThreadRecord,
    pub turns: Vec<TurnSnapshotRecord>,
    pub turn_events: Vec<TurnEventSnapshotRecord>,
    pub annotations: Vec<DiffAnnotationRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovePrepareRequest {
    pub migration_id: String,
    pub from_node_id: String,
    pub thread_id: String,
    pub title: String,
    pub repo_root: String,
    pub base_commit_sha: String,
    pub harness: HarnessKind,
    pub patch_sha256: String,
    pub patch_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovePrepareResponse {
    pub migration_id: String,
    pub accepted: bool,
    pub target_node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveCommitResponse {
    pub migration_id: String,
    pub committed: bool,
    pub remote_node_id: String,
    pub remote_thread_id: String,
    pub remote_worktree_path: String,
    pub remote_branch_name: String,
    pub allocated_port: u16,
    pub meta: PatchBundleMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveAbortRequest {
    pub migration_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveAbortResponse {
    pub migration_id: String,
    pub aborted: bool,
}
