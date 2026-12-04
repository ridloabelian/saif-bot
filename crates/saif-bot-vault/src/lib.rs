//! Persistent vault: SQLite WAL storage, fail-closed `SecretScope`, `LoginProfile` capsules,
//! `agy usage --json` quota parser, and deterministic account fallback FSM.

pub mod capsule;
pub mod db;
pub mod fallback;
pub mod quota;
pub mod secrets;

pub use capsule::{validate_profile_id, CapsuleError, CapsuleLayout, CapsuleManager};
pub use db::{
    ApprovalRequestRecord, DiffAnnotationRecord, NewThreadRecord, NewTurnRecord,
    PushSubscriptionRecord, ThreadMigrationRecord, ThreadRecord, TurnEventSnapshotRecord,
    TurnSnapshotRecord, VaultError, VaultStore,
};
pub use fallback::{CandidateProfile, FailureSignal, FallbackFsm, TransitionResult};
pub use quota::{
    classify_quota_state, parse_agy_usage_json, AgyTokenUsage, AgyUsageReport, QuotaError,
};
pub use secrets::{apply_headless_browser_guard, SecretError, SecretScope};
