use chrono::Utc;
use saif_bot_core::{redact_sensitive_text, ApprovalDecision, ApprovalKind, WsServerEvent};
use saif_bot_vault::{ApprovalRequestRecord, VaultError, VaultStore};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("approval request '{0}' not found")]
    NotFound(String),
    #[error("approval request '{id}' already resolved with status '{status}'")]
    AlreadyResolved { id: String, status: String },
}

/// Interactive human-approval coordinator backed by SQLite WAL and live WebSocket broadcasts.
pub struct ApprovalBroker {
    store: Arc<Mutex<VaultStore>>,
    waiters: Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>,
    events_tx: broadcast::Sender<WsServerEvent>,
}

impl ApprovalBroker {
    pub fn new(store: Arc<Mutex<VaultStore>>, events_tx: broadcast::Sender<WsServerEvent>) -> Self {
        Self {
            store,
            waiters: Mutex::new(HashMap::new()),
            events_tx,
        }
    }

    /// Create a pending approval request, broadcast `approval.required`, and return a oneshot waiter.
    pub fn request_approval(
        &self,
        thread_id: &str,
        kind: ApprovalKind,
        summary: &str,
        payload_json: &str,
        ttl_secs: u64,
    ) -> Result<(ApprovalRequestRecord, oneshot::Receiver<ApprovalDecision>), ApprovalError> {
        let now = Utc::now().timestamp();
        let ttl = i64::try_from(ttl_secs.clamp(30, 86400)).unwrap_or(600);
        let approval_id = format!("apr-{}", &Uuid::new_v4().to_string()[..12]);
        let clean_summary = redact_sensitive_text(summary);
        let clean_payload = redact_sensitive_text(payload_json);

        let record = ApprovalRequestRecord {
            approval_id: approval_id.clone(),
            thread_id: thread_id.to_string(),
            kind,
            summary: clean_summary,
            payload_json: clean_payload,
            status: "pending".to_string(),
            resolved_via: None,
            expires_at: now.saturating_add(ttl),
            created_at: now,
            resolved_at: None,
        };

        {
            let guard = self.store.lock().expect("vault mutex");
            guard.insert_approval_request(&record)?;
        }

        let stored = {
            let guard = self.store.lock().expect("vault mutex");
            guard.get_approval_request(&approval_id)?.unwrap_or(record)
        };

        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.waiters.lock() {
            map.insert(approval_id.clone(), tx);
        }

        let _ = self.events_tx.send(WsServerEvent::ApprovalRequired {
            approval_id: stored.approval_id.clone(),
            thread_id: stored.thread_id.clone(),
            kind: stored.kind,
            summary: stored.summary.clone(),
            expires_at: stored.expires_at,
        });

        Ok((stored, rx))
    }

    /// Resolve a pending approval atomically and wake any suspended caller.
    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
        resolved_via: &str,
    ) -> Result<ApprovalRequestRecord, ApprovalError> {
        let now = Utc::now().timestamp();
        let next_status = match decision {
            ApprovalDecision::Approve => "approved",
            ApprovalDecision::Deny => "denied",
        };

        let updated = {
            let guard = self.store.lock().expect("vault mutex");
            let _ = guard.expire_pending_approvals(now)?;
            let changed =
                guard.resolve_approval_request(approval_id, next_status, resolved_via, now)?;
            if changed == 0 {
                let existing = guard.get_approval_request(approval_id)?;
                return match existing {
                    None => Err(ApprovalError::NotFound(approval_id.to_string())),
                    Some(rec) => Err(ApprovalError::AlreadyResolved {
                        id: rec.approval_id,
                        status: rec.status,
                    }),
                };
            }
            guard
                .get_approval_request(approval_id)?
                .ok_or_else(|| ApprovalError::NotFound(approval_id.to_string()))?
        };

        if let Ok(mut map) = self.waiters.lock() {
            if let Some(tx) = map.remove(approval_id) {
                let _ = tx.send(decision);
            }
        }

        let _ = self.events_tx.send(WsServerEvent::ApprovalResolved {
            approval_id: updated.approval_id.clone(),
            thread_id: updated.thread_id.clone(),
            status: updated.status.clone(),
            detail: None,
        });

        Ok(updated)
    }

    pub fn list_pending(&self) -> Result<Vec<ApprovalRequestRecord>, ApprovalError> {
        let now = Utc::now().timestamp();
        let guard = self.store.lock().expect("vault mutex");
        let _ = guard.expire_pending_approvals(now)?;
        Ok(guard.list_approval_requests(Some("pending"))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saif_bot_core::{
        AccountState, HarnessKind, InboxState, LoginProfileRecord, NodeSnapshot, NodeStatus,
        ThreadMode,
    };
    use saif_bot_vault::NewThreadRecord;

    #[tokio::test]
    async fn broker_wakes_waiter_and_blocks_double_resolution() {
        let store = Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap()));
        {
            let g = store.lock().unwrap();
            g.upsert_node(&NodeSnapshot {
                node_id: "local".into(),
                hostname: "h".into(),
                magic_dns: "h".into(),
                tailscale_ip: "127.0.0.1".into(),
                os: "linux".into(),
                total_ram_mb: 4096,
                avail_ram_mb: 2048,
                active_sessions: 0,
                max_sessions: 2,
                status: NodeStatus::Online,
                last_heartbeat_at: 100,
            })
            .unwrap();
            g.upsert_profile(&LoginProfileRecord {
                profile_id: "agy-01".into(),
                harness: HarnessKind::Agy,
                label: "p".into(),
                node_id: "local".into(),
                capsule_dir: "/tmp".into(),
                priority_rank: 1,
                max_concurrent: 1,
                active_leases: 0,
                state: AccountState::Active,
                cooldown_until: None,
                last_error: None,
                updated_at: 100,
            })
            .unwrap();
            g.create_thread(NewThreadRecord {
                thread_id: "thr-1",
                title: "demo",
                repo_root: "/repo",
                worktree_path: "/wt",
                branch_name: "saif/demo",
                base_commit_sha: "abc",
                allocated_port: Some(41000),
                owner_node_id: "local",
                active_profile_id: Some("agy-01"),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Idle,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: None,
                created_at: 100,
            })
            .unwrap();
        }

        let (tx, mut rx) = broadcast::channel(16);
        let broker = ApprovalBroker::new(store, tx);
        let (rec, waiter) = broker
            .request_approval("thr-1", ApprovalKind::GitPush, "push main", "{}", 300)
            .unwrap();

        let ev = rx.recv().await.unwrap();
        assert!(matches!(ev, WsServerEvent::ApprovalRequired { .. }));

        let resolved = broker
            .resolve_approval(&rec.approval_id, ApprovalDecision::Approve, "pwa")
            .unwrap();
        assert_eq!(resolved.status, "approved");
        assert_eq!(waiter.await.unwrap(), ApprovalDecision::Approve);
        let ev_res = rx.recv().await.unwrap();
        assert!(matches!(
            ev_res,
            WsServerEvent::ApprovalResolved { status, .. } if status == "approved"
        ));

        let err = broker
            .resolve_approval(&rec.approval_id, ApprovalDecision::Deny, "cli")
            .unwrap_err();
        assert!(matches!(err, ApprovalError::AlreadyResolved { .. }));
    }
}
