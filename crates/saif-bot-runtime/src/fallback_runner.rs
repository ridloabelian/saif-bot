use crate::adapter::{
    AcpStdioAdapter, AdapterError, AdapterEvent, ClaudeStreamAdapter, CodexExecAdapter,
    HarnessAdapter, TurnOutput, TurnRequest,
};
use crate::harness_probe::resolve_binary_path;
use async_trait::async_trait;
use chrono::Utc;
use saif_bot_core::{
    redact_sensitive_text, FallbackChainPolicy, HarnessKind, InboxState, LoginProfileRecord,
};
use saif_bot_git::git_status_short;
use saif_bot_vault::{
    CandidateProfile, CapsuleManager, FallbackFsm, NewTurnRecord, SecretScope, VaultError,
    VaultStore,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum FallbackRunError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("no eligible LoginProfile available for fallback")]
    NoEligibleProfile,
    #[error("fallback chain exhausted after {attempts} attempts: {last_error}")]
    ChainExhausted { attempts: usize, last_error: String },
    #[error("adapter failed: {0}")]
    Adapter(#[from] AdapterError),
}

/// Checkpoint preserved across mid-turn fallback hops so the next harness resumes cleanly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCheckpoint {
    pub original_prompt: String,
    pub completed_tools: Vec<String>,
    pub partial_text: String,
    pub git_status_short: String,
    pub attempted_profiles: Vec<String>,
}

impl TurnCheckpoint {
    /// Build a redacted continuation prompt avoiding duplicate work after a mid-turn `429`.
    pub fn build_continuation_prompt(&self) -> String {
        let mut out = String::new();
        out.push_str("[saif-bot mid-turn fallback continuation]\n");
        out.push_str("Original user goal:\n");
        out.push_str(&redact_sensitive_text(&self.original_prompt));
        out.push('\n');

        if !self.completed_tools.is_empty() {
            out.push_str("\nAlready completed tools before handoff (do not repeat):\n");
            for tool in &self.completed_tools {
                out.push_str("- ");
                out.push_str(&redact_sensitive_text(tool));
                out.push('\n');
            }
        }
        if !self.git_status_short.trim().is_empty() {
            out.push_str("\nCurrent worktree git status:\n");
            out.push_str(self.git_status_short.trim());
            out.push('\n');
        }
        if !self.partial_text.trim().is_empty() {
            let tail: String = self
                .partial_text
                .chars()
                .rev()
                .take(800)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            out.push_str("\nPartial prior output excerpt:\n");
            out.push_str(&redact_sensitive_text(&tail));
            out.push('\n');
        }
        out.push_str("\nContinue from the current worktree state and finish the remaining work.");
        out
    }
}

/// Notification emitted whenever `FallbackExecutor` switches profiles/harnesses mid-turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackHandoffEvent {
    pub thread_id: String,
    pub from_profile: String,
    pub to_profile: String,
    pub from_harness: HarnessKind,
    pub to_harness: HarnessKind,
    pub reason: String,
    pub cooldown_until: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackExecutionReport {
    pub turn_id: String,
    pub active_profile_id: String,
    pub active_harness: HarnessKind,
    pub fallback_count: u32,
    pub handoffs: Vec<FallbackHandoffEvent>,
    pub output: TurnOutput,
}

#[async_trait]
pub trait AdapterFactory: Send + Sync {
    fn build(
        &self,
        profile: &LoginProfileRecord,
        saif_bot_home: &Path,
        scope: &SecretScope,
    ) -> Result<Box<dyn HarnessAdapter>, AdapterError>;
}

/// Default production factory constructing real `agy`, `claude`, `codex`, and `saif-acp` adapters.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultAdapterFactory;

#[async_trait]
impl AdapterFactory for DefaultAdapterFactory {
    fn build(
        &self,
        profile: &LoginProfileRecord,
        saif_bot_home: &Path,
        scope: &SecretScope,
    ) -> Result<Box<dyn HarnessAdapter>, AdapterError> {
        let bin_name = profile.harness.binary_name();
        let bin_path = resolve_binary_path(bin_name).ok_or_else(|| {
            AdapterError::ProcessFailed(format!("harness binary '{bin_name}' not found"))
        })?;
        let layout = CapsuleManager::layout_for(
            Path::new(&profile.capsule_dir),
            &profile.profile_id,
            profile.harness,
        );
        match profile.harness {
            HarnessKind::Agy | HarnessKind::SaifAcp => Ok(Box::new(AcpStdioAdapter::from_capsule(
                bin_path,
                &layout,
                scope,
                saif_bot_home,
            ))),
            HarnessKind::Claude => Ok(Box::new(ClaudeStreamAdapter::from_capsule(
                bin_path,
                &layout,
                scope,
                saif_bot_home,
            ))),
            HarnessKind::Codex => Ok(Box::new(CodexExecAdapter::from_capsule(
                bin_path,
                &layout,
                scope,
                saif_bot_home,
            ))),
        }
    }
}

/// Orchestrates a turn across `LoginProfile`s and harnesses with checkpointed mid-turn fallback.
pub struct FallbackExecutor<'a> {
    pub store: Arc<Mutex<VaultStore>>,
    pub policy: &'a FallbackChainPolicy,
    pub factory: &'a dyn AdapterFactory,
    pub saif_bot_home: &'a Path,
    pub scope: &'a SecretScope,
}

impl<'a> FallbackExecutor<'a> {
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_turn(
        &self,
        thread_id: &str,
        seq: i64,
        preferred_profile_id: Option<&str>,
        external_session_id: Option<String>,
        prompt: &str,
        cwd: &Path,
        max_hops: usize,
        adapter_events: mpsc::UnboundedSender<AdapterEvent>,
        handoff_events: Option<mpsc::UnboundedSender<FallbackHandoffEvent>>,
        cancel: CancellationToken,
    ) -> Result<FallbackExecutionReport, FallbackRunError> {
        let mut checkpoint = TurnCheckpoint {
            original_prompt: prompt.to_string(),
            ..Default::default()
        };
        let mut attempted: BTreeSet<String> = BTreeSet::new();
        let mut handoffs = Vec::new();
        let mut current_external_sid = external_session_id;
        let mut last_error = String::new();
        let hop_limit = max_hops.max(1);

        let mut active_profile = self.pick_profile(preferred_profile_id, &attempted)?;

        for hop in 0..hop_limit {
            let turn_id = format!("turn-{}", &Uuid::new_v4().to_string()[..12]);
            let now = Utc::now().timestamp();
            let turn_prompt = if hop == 0 {
                prompt.to_string()
            } else {
                checkpoint.build_continuation_prompt()
            };

            let allocated_port = {
                let guard = self.store.lock().expect("vault mutex");
                if !guard.try_acquire_lease(&active_profile.profile_id, now)? {
                    attempted.insert(active_profile.profile_id.clone());
                    active_profile = match self.pick_profile_locked(&guard, None, &attempted) {
                        Ok(p) => p,
                        Err(_) => {
                            return Err(FallbackRunError::ChainExhausted {
                                attempts: hop + 1,
                                last_error: "all candidate profiles at max_concurrent".into(),
                            })
                        }
                    };
                    if !guard.try_acquire_lease(&active_profile.profile_id, now)? {
                        return Err(FallbackRunError::NoEligibleProfile);
                    }
                }
                let allocated_port = guard.get_thread(thread_id)?.and_then(|t| t.allocated_port);
                guard.insert_turn_record(NewTurnRecord {
                    turn_id: &turn_id,
                    thread_id,
                    seq: seq + i64::try_from(hop).unwrap_or(0),
                    profile_id: &active_profile.profile_id,
                    harness: active_profile.harness,
                    user_prompt: &turn_prompt,
                    started_at: now,
                })?;
                guard.update_thread_harness_and_profile(
                    thread_id,
                    active_profile.harness,
                    &active_profile.profile_id,
                    current_external_sid.as_deref(),
                    now,
                )?;
                guard.update_thread_state(
                    thread_id,
                    InboxState::Working,
                    Some(&active_profile.profile_id),
                    current_external_sid.as_deref(),
                    None,
                    now,
                )?;
                allocated_port
            };

            let adapter = self
                .factory
                .build(&active_profile, self.saif_bot_home, self.scope)?;

            let mut extra_env = std::collections::BTreeMap::new();
            if let Some(port) = allocated_port {
                extra_env.insert("SAIF_PORT_BASE".to_string(), port.to_string());
                extra_env.insert("PORT".to_string(), port.to_string());
                extra_env.insert("SAIF_THREAD_ID".to_string(), thread_id.to_string());
            }

            let req = TurnRequest {
                thread_id: thread_id.to_string(),
                external_session_id: current_external_sid.clone(),
                prompt: turn_prompt,
                cwd: cwd.to_path_buf(),
                extra_env,
            };

            let (local_tx, mut local_rx) = mpsc::unbounded_channel();
            let fwd_tx = adapter_events.clone();
            let fwd_store = Arc::clone(&self.store);
            let fwd_turn_id = turn_id.clone();
            let fwd_thread_id = thread_id.to_string();
            let forwarder = tokio::spawn(async move {
                let mut partial_text = String::new();
                let mut completed_tools = Vec::new();
                while let Some(ev) = local_rx.recv().await {
                    let ts = Utc::now().timestamp();
                    let persist: Option<(&str, String)> = match &ev {
                        AdapterEvent::TextDelta(t) => {
                            partial_text.push_str(t);
                            Some(("text_delta", serde_json::json!({ "text": t }).to_string()))
                        }
                        AdapterEvent::ThinkingDelta(t) => Some((
                            "thinking_delta",
                            serde_json::json!({ "text": t }).to_string(),
                        )),
                        AdapterEvent::ToolStart { name, raw_input } => Some((
                            "tool_call",
                            serde_json::json!({ "name": name, "input": raw_input }).to_string(),
                        )),
                        AdapterEvent::ToolComplete {
                            name,
                            output_preview,
                            ok,
                        } => {
                            completed_tools
                                .push(format!("{name}: {}", if *ok { "ok" } else { "failed" }));
                            Some((
                                "tool_result",
                                serde_json::json!({
                                    "name": name,
                                    "output": output_preview,
                                    "ok": ok
                                })
                                .to_string(),
                            ))
                        }
                        AdapterEvent::SessionReady { .. } | AdapterEvent::Completed { .. } => None,
                    };
                    if let Some((kind, payload)) = persist {
                        if let Ok(guard) = fwd_store.lock() {
                            let _ = guard.append_turn_event(
                                &fwd_turn_id,
                                &fwd_thread_id,
                                kind,
                                &payload,
                                ts,
                            );
                        }
                    }
                    let _ = fwd_tx.send(ev);
                }
                (partial_text, completed_tools)
            });

            let res = adapter.run_turn(&req, local_tx, cancel.clone()).await;
            if let Ok((partial_text, completed_tools)) = forwarder.await {
                checkpoint.partial_text.push_str(&partial_text);
                checkpoint.completed_tools.extend(completed_tools);
            }

            let finish_ts = Utc::now().timestamp();
            {
                let guard = self.store.lock().expect("vault mutex");
                guard.release_lease(&active_profile.profile_id, finish_ts)?;
            }

            match res {
                Ok(out) => {
                    let guard = self.store.lock().expect("vault mutex");
                    guard.finish_turn(
                        &turn_id,
                        "completed",
                        Some(&out.stop_reason),
                        u32::try_from(handoffs.len()).unwrap_or(0),
                        Some(&out.final_text),
                        finish_ts,
                    )?;
                    guard.index_turn_fts(thread_id, &turn_id, &out.final_text)?;
                    guard.update_thread_state(
                        thread_id,
                        InboxState::Done,
                        Some(&active_profile.profile_id),
                        Some(&out.external_session_id),
                        None,
                        finish_ts,
                    )?;
                    return Ok(FallbackExecutionReport {
                        turn_id,
                        active_profile_id: active_profile.profile_id,
                        active_harness: active_profile.harness,
                        fallback_count: u32::try_from(handoffs.len()).unwrap_or(0),
                        handoffs,
                        output: out,
                    });
                }
                Err(err) => {
                    last_error = redact_sensitive_text(&err.to_string());
                    let Some(signal) = err.to_failure_signal() else {
                        let guard = self.store.lock().expect("vault mutex");
                        let status = if matches!(err, AdapterError::Cancelled) {
                            "cancelled"
                        } else {
                            "failed"
                        };
                        guard.finish_turn(
                            &turn_id,
                            status,
                            Some(&last_error),
                            u32::try_from(handoffs.len()).unwrap_or(0),
                            Some(&checkpoint.partial_text),
                            finish_ts,
                        )?;
                        let next_inbox = if matches!(err, AdapterError::Cancelled) {
                            InboxState::Idle
                        } else {
                            InboxState::NeedsYou
                        };
                        guard.update_thread_state(
                            thread_id, next_inbox, None, None, None, finish_ts,
                        )?;
                        return Err(FallbackRunError::Adapter(err));
                    };

                    let transition = FallbackFsm::on_failure(
                        &signal,
                        u32::try_from(hop).unwrap_or(0),
                        finish_ts,
                        self.policy,
                    );
                    checkpoint
                        .attempted_profiles
                        .push(active_profile.profile_id.clone());
                    attempted.insert(active_profile.profile_id.clone());
                    checkpoint.git_status_short = git_status_short(cwd).unwrap_or_default();

                    {
                        let guard = self.store.lock().expect("vault mutex");
                        guard.update_profile_state(
                            &active_profile.profile_id,
                            transition.next_state,
                            transition.cooldown_until,
                            Some(&last_error),
                            finish_ts,
                        )?;
                        guard.finish_turn(
                            &turn_id,
                            "fallback_handoff",
                            Some(&transition.reason),
                            u32::try_from(handoffs.len() + 1).unwrap_or(1),
                            Some(&checkpoint.build_continuation_prompt()),
                            finish_ts,
                        )?;
                    }

                    if hop + 1 >= hop_limit {
                        break;
                    }
                    let next_profile = match self.pick_profile(None, &attempted) {
                        Ok(p) => p,
                        Err(_) => break,
                    };

                    let handoff = FallbackHandoffEvent {
                        thread_id: thread_id.to_string(),
                        from_profile: active_profile.profile_id.clone(),
                        to_profile: next_profile.profile_id.clone(),
                        from_harness: active_profile.harness,
                        to_harness: next_profile.harness,
                        reason: transition.reason,
                        cooldown_until: transition.cooldown_until,
                    };
                    if let Some(tx) = &handoff_events {
                        let _ = tx.send(handoff.clone());
                    }
                    handoffs.push(handoff);
                    // Switching capsules/harnesses starts a fresh external session ID.
                    current_external_sid = None;
                    active_profile = next_profile;
                }
            }
        }

        Err(FallbackRunError::ChainExhausted {
            attempts: attempted.len(),
            last_error,
        })
    }

    fn pick_profile(
        &self,
        preferred_id: Option<&str>,
        excluded: &BTreeSet<String>,
    ) -> Result<LoginProfileRecord, FallbackRunError> {
        let guard = self.store.lock().expect("vault mutex");
        self.pick_profile_locked(&guard, preferred_id, excluded)
    }

    fn pick_profile_locked(
        &self,
        guard: &VaultStore,
        preferred_id: Option<&str>,
        excluded: &BTreeSet<String>,
    ) -> Result<LoginProfileRecord, FallbackRunError> {
        let now = Utc::now().timestamp();
        let mut records = guard.list_profiles()?;
        let recovered = FallbackFsm::recover_cooldowns(&mut records, now);
        for id in &recovered {
            guard.update_profile_state(id, saif_bot_core::AccountState::Active, None, None, now)?;
        }

        if let Some(pref) = preferred_id {
            if !excluded.contains(pref) {
                if let Some(rec) = records.iter().find(|r| {
                    r.profile_id == pref
                        && r.state.is_routable()
                        && r.active_leases < r.max_concurrent
                        && r.cooldown_until.map(|u| u <= now).unwrap_or(true)
                }) {
                    return Ok(rec.clone());
                }
            }
        }

        let mut candidates = Vec::new();
        for r in records {
            if excluded.contains(&r.profile_id) {
                continue;
            }
            let buckets = guard.latest_quota_for_profile(&r.profile_id)?;
            let min_q = buckets
                .iter()
                .map(|b| b.remaining_fraction)
                .reduce(f64::min);
            candidates.push(CandidateProfile {
                record: r,
                min_quota_fraction: min_q,
            });
        }

        FallbackFsm::select_next(&candidates, None, self.policy, now)
            .map(|c| c.record.clone())
            .ok_or(FallbackRunError::NoEligibleProfile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saif_bot_core::{AccountState, FallbackChainPolicy, NodeSnapshot, NodeStatus, ThreadMode};
    use saif_bot_vault::NewThreadRecord;
    use tempfile::TempDir;

    struct MockFactory;

    #[async_trait]
    impl AdapterFactory for MockFactory {
        fn build(
            &self,
            profile: &LoginProfileRecord,
            _home: &Path,
            _scope: &SecretScope,
        ) -> Result<Box<dyn HarnessAdapter>, AdapterError> {
            Ok(Box::new(MockAdapter {
                harness: profile.harness,
                fail_429: profile.profile_id == "agy-01",
            }))
        }
    }

    struct MockAdapter {
        harness: HarnessKind,
        fail_429: bool,
    }

    #[async_trait]
    impl HarnessAdapter for MockAdapter {
        fn harness_kind(&self) -> HarnessKind {
            self.harness
        }

        async fn run_turn(
            &self,
            req: &TurnRequest,
            events: mpsc::UnboundedSender<AdapterEvent>,
            _cancel: CancellationToken,
        ) -> Result<TurnOutput, AdapterError> {
            if self.fail_429 {
                let _ = events.send(AdapterEvent::ToolComplete {
                    name: "read_file".into(),
                    output_preview: "ok".into(),
                    ok: true,
                });
                let _ = events.send(AdapterEvent::TextDelta("partial work".into()));
                return Err(AdapterError::RateLimited {
                    retry_after_secs: Some(300),
                    detail: "429 Too Many Requests".into(),
                });
            }
            assert!(req.prompt.contains("mid-turn fallback continuation"));
            assert!(req.prompt.contains("read_file: ok"));
            let _ = events.send(AdapterEvent::TextDelta("completed after handoff".into()));
            Ok(TurnOutput {
                external_session_id: "claude-sess-7".into(),
                stop_reason: "end_turn".into(),
                final_text: "completed after handoff".into(),
                tool_summaries: vec!["edit_file: ok".into()],
            })
        }
    }

    #[tokio::test]
    async fn executes_mid_turn_429_handoff_preserving_checkpoint_and_releasing_leases() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap()));
        {
            let guard = store.lock().unwrap();
            guard
                .upsert_node(&NodeSnapshot {
                    node_id: "local".into(),
                    hostname: "saif-group".into(),
                    magic_dns: "saif-group".into(),
                    tailscale_ip: "127.0.0.1".into(),
                    os: "linux".into(),
                    total_ram_mb: 7623,
                    avail_ram_mb: 5000,
                    active_sessions: 0,
                    max_sessions: 4,
                    status: NodeStatus::Online,
                    last_heartbeat_at: 100,
                })
                .unwrap();
            for (id, harness, rank) in [
                ("agy-01", HarnessKind::Agy, 1),
                ("claude-01", HarnessKind::Claude, 2),
            ] {
                guard
                    .upsert_profile(&LoginProfileRecord {
                        profile_id: id.into(),
                        harness,
                        label: id.into(),
                        node_id: "local".into(),
                        capsule_dir: tmp.path().join(id).to_string_lossy().into_owned(),
                        priority_rank: rank,
                        max_concurrent: 1,
                        active_leases: 0,
                        state: AccountState::Active,
                        cooldown_until: None,
                        last_error: None,
                        updated_at: 100,
                    })
                    .unwrap();
            }
            guard
                .create_thread(NewThreadRecord {
                    thread_id: "thr-fb",
                    title: "Fallback test",
                    repo_root: tmp.path().to_str().unwrap(),
                    worktree_path: tmp.path().to_str().unwrap(),
                    branch_name: "saif/fb",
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

        let policy = FallbackChainPolicy::default();
        let factory = MockFactory;
        let scope = SecretScope::empty(false, true);
        let exec = FallbackExecutor {
            store: Arc::clone(&store),
            policy: &policy,
            factory: &factory,
            saif_bot_home: tmp.path(),
            scope: &scope,
        };

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let (ho_tx, mut ho_rx) = mpsc::unbounded_channel();
        let report = exec
            .execute_turn(
                "thr-fb",
                1,
                Some("agy-01"),
                None,
                "implement feature X",
                tmp.path(),
                4,
                ev_tx,
                Some(ho_tx),
                CancellationToken::new(),
            )
            .await
            .unwrap();

        assert_eq!(report.active_profile_id, "claude-01");
        assert_eq!(report.fallback_count, 1);
        assert_eq!(report.output.final_text, "completed after handoff");

        let handoff = ho_rx.try_recv().unwrap();
        assert_eq!(handoff.from_profile, "agy-01");
        assert_eq!(handoff.to_profile, "claude-01");

        let guard = store.lock().unwrap();
        let p_agy = guard.get_profile("agy-01").unwrap().unwrap();
        assert_eq!(p_agy.state, AccountState::ParkedCooldown);
        assert_eq!(p_agy.active_leases, 0);
        let p_claude = guard.get_profile("claude-01").unwrap().unwrap();
        assert_eq!(p_claude.active_leases, 0);
        let thr = guard.get_thread("thr-fb").unwrap().unwrap();
        assert_eq!(thr.inbox_state, InboxState::Done);
        assert_eq!(thr.active_profile_id.as_deref(), Some("claude-01"));
    }
}
