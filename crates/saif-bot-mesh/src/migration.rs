use crate::client::MeshClient;
use crate::error::MeshError;
use crate::protocol::{
    MoveAbortRequest, MoveCommitResponse, MovePrepareRequest, ThreadMigrationSnapshot,
};
use chrono::Utc;
use saif_bot_git::{export_clean_patch_bundle, PatchBundleMeta, MAX_MIGRATION_BUNDLE_BYTES};
use saif_bot_vault::{ThreadMigrationRecord, VaultStore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub struct MoveThreadParams<'a> {
    pub saif_bot_home: &'a Path,
    pub thread_id: &'a str,
    pub target_node_id: &'a str,
    pub target_addr: &'a str,
    pub remote_repo_path: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveThreadOutcome {
    pub migration_id: String,
    pub source_thread_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub remote_thread_id: String,
    pub remote_worktree_path: String,
    pub remote_branch_name: String,
    pub remote_allocated_port: u16,
    pub bundle_meta: PatchBundleMeta,
}

/// Coordinates atomic cross-node `Move Thread` (lock -> export `< 50 MiB` secret-free bundle ->
/// `prepare` -> `transfer` -> `mark_thread_migrated` without split-brain).
pub struct MoveThreadCoordinator;

impl MoveThreadCoordinator {
    pub async fn move_thread(
        source_store: &Arc<Mutex<VaultStore>>,
        client: &MeshClient,
        params: MoveThreadParams<'_>,
    ) -> Result<MoveThreadOutcome, MeshError> {
        let now = Utc::now().timestamp();
        let migration_id = format!("mig-{}", &Uuid::new_v4().to_string()[..12]);

        let (thread, snapshot_json) = {
            let g = source_store.lock().expect("vault mutex");
            let thread = g
                .get_thread(params.thread_id)?
                .ok_or_else(|| MeshError::ThreadNotFound(params.thread_id.to_string()))?;
            if let Some(existing) = &thread.migrated_to_node {
                return Err(MeshError::AlreadyMigrated {
                    thread_id: thread.thread_id,
                    to_node_id: existing.clone(),
                });
            }
            let turns = g.list_turns_for_thread(params.thread_id)?;
            let turn_events = g.list_turn_events_for_thread(params.thread_id)?;
            let annotations = g.list_diff_annotations(params.thread_id, None)?;
            let snap = ThreadMigrationSnapshot {
                thread: thread.clone(),
                turns,
                turn_events,
                annotations,
            };
            let json_str = serde_json::to_string_pretty(&snap)?;
            (thread, json_str)
        };

        let migrations_dir = params.saif_bot_home.join("migrations");
        fs::create_dir_all(&migrations_dir)?;
        let bundle_path = migrations_dir.join(format!("out-{migration_id}.tar.gz"));

        let meta = match export_clean_patch_bundle(
            Path::new(&thread.worktree_path),
            &thread.thread_id,
            &snapshot_json,
            &bundle_path,
        ) {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&bundle_path);
                return Err(MeshError::Git(e));
            }
        };

        if meta.bundle_bytes >= MAX_MIGRATION_BUNDLE_BYTES {
            let _ = fs::remove_file(&bundle_path);
            return Err(MeshError::BundleTooLarge {
                bytes: meta.bundle_bytes,
                max_bytes: MAX_MIGRATION_BUNDLE_BYTES,
            });
        }

        let bundle_bytes = fs::read(&bundle_path)?;
        let _ = fs::remove_file(&bundle_path);

        {
            let g = source_store.lock().expect("vault mutex");
            g.insert_thread_migration(&ThreadMigrationRecord {
                migration_id: migration_id.clone(),
                thread_id: thread.thread_id.clone(),
                from_node_id: thread.owner_node_id.clone(),
                to_node_id: params.target_node_id.to_string(),
                patch_sha256: meta.patch_sha256.clone(),
                patch_bytes: meta.bundle_bytes as u64,
                state: "prepared".to_string(),
                created_at: now,
            })?;
        }

        let prepare_req = MovePrepareRequest {
            migration_id: migration_id.clone(),
            from_node_id: thread.owner_node_id.clone(),
            thread_id: thread.thread_id.clone(),
            title: thread.title.clone(),
            repo_root: params.remote_repo_path.to_string(),
            base_commit_sha: meta.base_commit_sha.clone(),
            harness: thread.harness,
            patch_sha256: meta.patch_sha256.clone(),
            patch_bytes: meta.bundle_bytes as u64,
        };

        if let Err(e) = client.move_prepare(params.target_addr, &prepare_req).await {
            let g = source_store.lock().expect("vault mutex");
            let _ = g.update_thread_migration_state(&migration_id, "rolled_back");
            return Err(e);
        }

        let commit_resp: MoveCommitResponse = match client
            .move_transfer(
                params.target_addr,
                &migration_id,
                &meta.patch_sha256,
                bundle_bytes,
            )
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                let _ = client
                    .move_abort(
                        params.target_addr,
                        &MoveAbortRequest {
                            migration_id: migration_id.clone(),
                            reason: e.to_string(),
                        },
                    )
                    .await;
                let g = source_store.lock().expect("vault mutex");
                let _ = g.update_thread_migration_state(&migration_id, "rolled_back");
                return Err(e);
            }
        };

        let commit_now = Utc::now().timestamp();
        {
            let g = source_store.lock().expect("vault mutex");
            let changed =
                g.mark_thread_migrated(&thread.thread_id, params.target_node_id, commit_now)?;
            if changed == 0 {
                let _ = g.update_thread_migration_state(&migration_id, "rolled_back");
                return Err(MeshError::AlreadyMigrated {
                    thread_id: thread.thread_id,
                    to_node_id: params.target_node_id.to_string(),
                });
            }
            g.update_thread_migration_state(&migration_id, "committed")?;
        }

        Ok(MoveThreadOutcome {
            migration_id,
            source_thread_id: thread.thread_id,
            from_node_id: thread.owner_node_id,
            to_node_id: commit_resp.remote_node_id,
            remote_thread_id: commit_resp.remote_thread_id,
            remote_worktree_path: commit_resp.remote_worktree_path,
            remote_branch_name: commit_resp.remote_branch_name,
            remote_allocated_port: commit_resp.allocated_port,
            bundle_meta: meta,
        })
    }
}
