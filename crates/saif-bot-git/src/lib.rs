//! Git worktree isolation, deterministic port allocation, unified diff parsing,
//! line-anchored review prompt generation, guarded VCS actions, and clean `< 50 MiB` patch bundles.

pub mod actions;
pub mod diff;
pub mod error;
pub mod patch_bundle;
pub mod worktree;

pub use actions::{create_pull_request, push_branch, stage_and_commit};
pub use diff::{
    collect_worktree_diff, format_diff_review_prompt, parse_unified_diff, DiffFile, DiffHunk,
    DiffLine, DiffLineKind, UnifiedDiff,
};
pub use error::GitError;
pub use patch_bundle::{
    export_clean_patch_bundle, verify_and_apply_patch_bundle,
    verify_and_apply_patch_bundle_with_snapshot, AppliedPatchBundle, PatchBundleMeta,
    MAX_MIGRATION_BUNDLE_BYTES,
};
pub use worktree::{
    ensure_commit_available, git_status_short, PortAllocator, WorktreeLease, WorktreeManager,
};
