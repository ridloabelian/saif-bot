use crate::server::WebState;
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use saif_bot_core::rpc::TurnDeltaKind;
use saif_bot_core::{
    redact_sensitive_text, ApprovalDecision, ApprovalKind, DiffAnnotationPayload, HarnessKind,
    InboxState, NodeSnapshot, NodeStatus, ThreadMode, WsServerEvent,
};
use saif_bot_git::{create_pull_request, format_diff_review_prompt, push_branch, WorktreeManager};
use saif_bot_mesh::{MeshClient, MoveThreadCoordinator, MoveThreadParams, NodeIdentityKey};
use saif_bot_runtime::{
    is_interactive_pty_prompt, read_host_memory, run_mcp_audit_optional, AdapterError,
    AdapterEvent, AdapterFactory, AdmissionDecision, DefaultAdapterFactory, FallbackExecutor,
    FallbackHandoffEvent, FallbackRunError, PtyEvent, PtyIpcServerMsg, PtySessionConfig,
    PtySocketServer, PtySupervisor, SaifGuard,
};
use saif_bot_vault::{
    apply_headless_browser_guard, ApprovalRequestRecord, CapsuleManager, NewThreadRecord,
    SecretScope, ThreadRecord, VaultStore,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone)]
pub struct MeshRuntimeCreds {
    pub node_id: String,
    pub cluster_secret: String,
    pub node_key_pkcs8_b64: Option<String>,
}

impl fmt::Debug for MeshRuntimeCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshRuntimeCreds")
            .field("node_id", &self.node_id)
            .field("cluster_secret", &"[REDACTED]")
            .field(
                "node_key_configured",
                &self.node_key_pkcs8_b64.as_ref().is_some(),
            )
            .finish()
    }
}

pub struct ManagedPty {
    pub supervisor: Arc<PtySupervisor>,
    pub socket_path: PathBuf,
    _socket_server: PtySocketServer,
    bridge_task: tokio::task::JoinHandle<()>,
}

impl Drop for ManagedPty {
    fn drop(&mut self) {
        self.bridge_task.abort();
    }
}

/// Shared runtime registry owning active turn cancellations, persistent PTY sessions,
/// the harness adapter factory, and optional Mesh RPC credentials.
pub struct RuntimeRegistry {
    pub adapter_factory: Mutex<Arc<dyn AdapterFactory>>,
    pub active_turns: Mutex<HashMap<String, CancellationToken>>,
    pub ptys: Mutex<HashMap<String, ManagedPty>>,
    pub mesh_creds: Mutex<Option<MeshRuntimeCreds>>,
}

impl Default for RuntimeRegistry {
    fn default() -> Self {
        Self {
            adapter_factory: Mutex::new(Arc::new(DefaultAdapterFactory)),
            active_turns: Mutex::new(HashMap::new()),
            ptys: Mutex::new(HashMap::new()),
            mesh_creds: Mutex::new(None),
        }
    }
}

impl RuntimeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_adapter_factory(&self, factory: Arc<dyn AdapterFactory>) {
        if let Ok(mut g) = self.adapter_factory.lock() {
            *g = factory;
        }
    }

    pub fn get_adapter_factory(&self) -> Arc<dyn AdapterFactory> {
        self.adapter_factory
            .lock()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(DefaultAdapterFactory))
    }

    pub fn set_mesh_credentials(&self, creds: MeshRuntimeCreds) {
        if let Ok(mut g) = self.mesh_creds.lock() {
            *g = Some(creds);
        }
    }

    pub fn get_mesh_credentials(&self) -> Option<MeshRuntimeCreds> {
        self.mesh_creds.lock().ok().and_then(|g| g.clone())
    }
}

struct ActiveTurnGuard {
    runtime: Arc<RuntimeRegistry>,
    thread_id: String,
}

impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.runtime.active_turns.lock() {
            map.remove(&self.thread_id);
        }
    }
}

pub fn broadcast_inbox_snapshot(state: &WebState) {
    let threads: Vec<_> = {
        let Ok(g) = state.store.lock() else {
            return;
        };
        g.list_threads()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.to_summary())
            .collect()
    };
    let _ = state
        .events_tx
        .send(WsServerEvent::InboxSnapshot { threads });
}

pub fn dispatch_outbound_notifications(
    state: WebState,
    title: String,
    body: String,
    thread_id: String,
    approval: Option<ApprovalRequestRecord>,
) {
    let safe_title = redact_sensitive_text(&title);
    let safe_body = redact_sensitive_text(&body);
    tokio::spawn(async move {
        if let Some(push_client) = state.push_client.clone() {
            let subs = {
                state
                    .store
                    .lock()
                    .ok()
                    .and_then(|g| g.list_push_subscriptions().ok())
                    .unwrap_or_default()
            };
            let payload = json!({
                "title": safe_title,
                "body": safe_body,
                "thread_id": thread_id,
                "approval_id": approval.as_ref().map(|a| a.approval_id.clone()),
            });
            for sub in subs {
                match push_client.send_notification(&sub, &payload, 3600).await {
                    Ok(()) => {
                        if let Ok(g) = state.store.lock() {
                            let _ = g.touch_push_subscription(&sub.sub_id, Utc::now().timestamp());
                        }
                    }
                    Err(crate::vapid::VapidError::RemoteStatus {
                        status: 404 | 410, ..
                    }) => {
                        if let Ok(g) = state.store.lock() {
                            let _ = g.delete_push_subscription(&sub.endpoint);
                        }
                    }
                    Err(_) => {}
                }
            }
        }

        if let Some(tg) = state.telegram_adapter.clone() {
            let chat_ids = tg.config().allowed_chat_ids.clone();
            for chat_id in chat_ids {
                if let Some(req) = &approval {
                    let _ = tg.send_approval_card(chat_id, req).await;
                } else {
                    let msg = format!("{safe_title}\nThread: {thread_id}\n{safe_body}");
                    let _ = tg.send_text(chat_id, &msg).await;
                }
            }
        }
    });
}

fn default_mcp_paths() -> (PathBuf, PathBuf) {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    (
        home.join(".gemini").join("config").join("mcp_config.json"),
        home.join(".gemini").join("antigravity-cli").join("mcp"),
    )
}

fn ensure_node_row(
    store: &VaultStore,
    node_id: &str,
    mem: &saif_bot_runtime::HostMemorySnapshot,
) -> Result<(), String> {
    let existing = store.get_node(node_id).map_err(|e| e.to_string())?;
    if existing.is_some() {
        return Ok(());
    }
    let hostname = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| node_id.to_string());
    store
        .upsert_node(&NodeSnapshot {
            node_id: node_id.to_string(),
            hostname: hostname.clone(),
            magic_dns: hostname,
            tailscale_ip: "127.0.0.1".to_string(),
            os: std::env::consts::OS.to_string(),
            total_ram_mb: mem.total_mb(),
            avail_ram_mb: mem.available_mb(),
            active_sessions: 0,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: Utc::now().timestamp(),
        })
        .map_err(|e| e.to_string())
}

pub async fn create_managed_thread(
    state: &WebState,
    repo_root: &str,
    title: &str,
    harness: HarnessKind,
    profile_id: Option<&str>,
    node_id: Option<&str>,
) -> Result<ThreadRecord, (StatusCode, String)> {
    let clean_title = title.trim();
    if clean_title.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "thread title must not be empty".to_string(),
        ));
    }
    let clean_repo = repo_root.trim();
    if clean_repo.is_empty() || !Path::new(clean_repo).is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("repo_root '{clean_repo}' does not exist or is not a directory"),
        ));
    }

    let resolved_node = node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();

    let mem = match state.web_config.memory_override_for_tests {
        Some(m) => m,
        None => {
            read_host_memory().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
    };
    let (def_cfg, def_mcp) = default_mcp_paths();
    let mcp = run_mcp_audit_optional(
        &def_cfg,
        &def_mcp,
        state.config.guard.mcp_warn_mb,
        state.config.guard.mcp_warn_procs,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let (peers, used_ports, selected_profile) = {
        let g = state.store.lock().expect("vault mutex");
        ensure_node_row(&g, &resolved_node, &mem)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let peers: Vec<NodeSnapshot> = g
            .list_nodes()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .into_iter()
            .filter(|n| n.node_id != resolved_node)
            .collect();
        let used_ports = g
            .allocated_ports()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        let selected_profile = match profile_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pid) => {
                let p = g
                    .get_profile(pid)
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                    .ok_or_else(|| (StatusCode::NOT_FOUND, format!("profile '{pid}' not found")))?;
                Some(p.profile_id)
            }
            None => {
                let profiles = g
                    .list_profiles()
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                profiles
                    .iter()
                    .find(|p| p.harness == harness && p.state.is_routable())
                    .or_else(|| profiles.iter().find(|p| p.state.is_routable()))
                    .map(|p| p.profile_id.clone())
            }
        };
        (peers, used_ports, selected_profile)
    };

    let decision = SaifGuard::evaluate(harness, &mem, &mcp, &peers, &state.config.guard);
    let _ = state.events_tx.send(WsServerEvent::GuardAdvisory {
        node_id: resolved_node.clone(),
        mem_available_mb: mem.available_mb(),
        live_mcp_rss_mb: mcp.summary.total_rss_mb,
        decision: decision.kind_label().to_string(),
    });
    if let AdmissionDecision::RejectBackpressure { reason, .. } = decision {
        return Err((StatusCode::SERVICE_UNAVAILABLE, reason));
    }

    let thread_id = format!("thr-{}", &Uuid::new_v4().to_string()[..12]);
    let home_clone = state.saif_bot_home.clone();
    let repo_clone = PathBuf::from(clean_repo);
    let title_clone = clean_title.to_string();
    let tid_clone = thread_id.clone();

    let lease = tokio::task::spawn_blocking(move || {
        WorktreeManager::create_worktree(
            &home_clone,
            &repo_clone,
            &tid_clone,
            &title_clone,
            &used_ports,
        )
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let now = Utc::now().timestamp();
    let repo_root_str = lease.repo_root.to_string_lossy().into_owned();
    let wt_str = lease.worktree_path.to_string_lossy().into_owned();
    let created = {
        let g = state.store.lock().expect("vault mutex");
        if let Err(e) = g.create_thread(NewThreadRecord {
            thread_id: &thread_id,
            title: clean_title,
            repo_root: &repo_root_str,
            worktree_path: &wt_str,
            branch_name: &lease.branch_name,
            base_commit_sha: &lease.base_commit_sha,
            allocated_port: Some(lease.port_base),
            owner_node_id: &resolved_node,
            active_profile_id: selected_profile.as_deref(),
            harness,
            inbox_state: InboxState::Idle,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: now,
        }) {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
        }
        g.get_thread(&thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "thread missing immediately after creation".to_string(),
                )
            })?
    };

    broadcast_inbox_snapshot(state);
    Ok(created)
}

pub async fn start_thread_turn(
    state: &WebState,
    thread_id: &str,
    prompt: &str,
    annotations: Vec<DiffAnnotationPayload>,
    include_draft_annotations: bool,
) -> Result<i64, (StatusCode, String)> {
    let (thread, combined_annotations, seq) = {
        let g = state.store.lock().expect("vault mutex");
        let thread = g
            .get_thread(thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    format!("thread '{thread_id}' not found"),
                )
            })?;
        if let Some(dest) = &thread.migrated_to_node {
            return Err((
                StatusCode::CONFLICT,
                format!("thread '{thread_id}' is migrated to node '{dest}' and read-only"),
            ));
        }

        let mut all_annotations = annotations;
        if include_draft_annotations {
            let drafts = g
                .list_diff_annotations(thread_id, Some("draft"))
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            for d in drafts {
                all_annotations.push(DiffAnnotationPayload {
                    file_path: d.file_path,
                    hunk_header: d.hunk_header,
                    old_line: d.old_line,
                    new_line: d.new_line,
                    comment: d.comment,
                });
            }
        }
        let seq = g
            .next_turn_seq(thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        (thread, all_annotations, seq)
    };

    let review_xml = if combined_annotations.is_empty() {
        String::new()
    } else {
        format_diff_review_prompt(
            &thread.thread_id,
            &thread.branch_name,
            &combined_annotations,
        )
    };

    let trimmed_prompt = prompt.trim();
    let final_prompt = match (trimmed_prompt.is_empty(), review_xml.is_empty()) {
        (true, true) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "prompt and diff annotations cannot both be empty".to_string(),
            ));
        }
        (true, false) => review_xml,
        (false, true) => trimmed_prompt.to_string(),
        (false, false) => format!("{trimmed_prompt}\n\n{review_xml}"),
    };

    let cancel = CancellationToken::new();
    {
        let mut active = state.runtime.active_turns.lock().expect("turns mutex");
        if active.contains_key(thread_id) {
            return Err((
                StatusCode::CONFLICT,
                format!("thread '{thread_id}' already has a running turn"),
            ));
        }
        active.insert(thread_id.to_string(), cancel.clone());
    }

    {
        let g = state.store.lock().expect("vault mutex");
        let _ = g.update_thread_state(
            thread_id,
            InboxState::Working,
            None,
            None,
            None,
            Utc::now().timestamp(),
        );
    }
    broadcast_inbox_snapshot(state);

    let state_cloned = state.clone();
    let thread_id_owned = thread.thread_id.clone();
    let preferred_profile = thread.active_profile_id.clone();
    let ext_sid = thread.external_session_id.clone();
    let worktree_path = PathBuf::from(&thread.worktree_path);

    tokio::spawn(async move {
        let _active_guard = ActiveTurnGuard {
            runtime: Arc::clone(&state_cloned.runtime),
            thread_id: thread_id_owned.clone(),
        };
        let factory = state_cloned.runtime.get_adapter_factory();
        let scope = SecretScope::load_from_home(&state_cloned.saif_bot_home, false, true);

        let (ad_tx, mut ad_rx) = mpsc::unbounded_channel::<AdapterEvent>();
        let (ho_tx, mut ho_rx) = mpsc::unbounded_channel::<FallbackHandoffEvent>();

        let ev_tx_ad = state_cloned.events_tx.clone();
        let tid_ad = thread_id_owned.clone();
        let live_turn_tag = format!("seq-{seq}");
        let ad_fwd = tokio::spawn(async move {
            while let Some(ev) = ad_rx.recv().await {
                let delta = match ev {
                    AdapterEvent::TextDelta(t) => Some((TurnDeltaKind::Text, t)),
                    AdapterEvent::ThinkingDelta(t) => Some((TurnDeltaKind::Thinking, t)),
                    AdapterEvent::ToolStart { name, raw_input } => {
                        Some((TurnDeltaKind::ToolCall, format!("{name}: {raw_input}")))
                    }
                    AdapterEvent::ToolComplete {
                        name,
                        output_preview,
                        ok,
                    } => Some((
                        TurnDeltaKind::ToolResult,
                        format!(
                            "{name} ({}): {output_preview}",
                            if ok { "ok" } else { "err" }
                        ),
                    )),
                    AdapterEvent::SessionReady { .. } | AdapterEvent::Completed { .. } => None,
                };
                if let Some((kind, payload)) = delta {
                    let _ = ev_tx_ad.send(WsServerEvent::TurnDelta {
                        thread_id: tid_ad.clone(),
                        turn_id: live_turn_tag.clone(),
                        kind,
                        payload: redact_sensitive_text(&payload),
                    });
                }
            }
        });

        let state_ho = state_cloned.clone();
        let ho_fwd = tokio::spawn(async move {
            while let Some(ho) = ho_rx.recv().await {
                let _ = state_ho.events_tx.send(WsServerEvent::FallbackHandoff {
                    thread_id: ho.thread_id.clone(),
                    from_profile: ho.from_profile.clone(),
                    to_profile: ho.to_profile.clone(),
                    reason: ho.reason.clone(),
                    cooldown_until: ho.cooldown_until,
                });
                dispatch_outbound_notifications(
                    state_ho.clone(),
                    "Account Fallback Handoff".to_string(),
                    format!("{} -> {} ({})", ho.from_profile, ho.to_profile, ho.reason),
                    ho.thread_id,
                    None,
                );
            }
        });

        let exec = FallbackExecutor {
            store: Arc::clone(&state_cloned.store),
            policy: &state_cloned.config.fallback,
            factory: factory.as_ref(),
            saif_bot_home: &state_cloned.saif_bot_home,
            scope: &scope,
        };

        let result = exec
            .execute_turn(
                &thread_id_owned,
                seq,
                preferred_profile.as_deref(),
                ext_sid,
                &final_prompt,
                &worktree_path,
                4,
                ad_tx,
                Some(ho_tx),
                cancel,
            )
            .await;

        let _ = ad_fwd.await;
        let _ = ho_fwd.await;

        match result {
            Ok(report) => {
                if include_draft_annotations {
                    if let Ok(g) = state_cloned.store.lock() {
                        let _ = g.mark_annotations_sent(&thread_id_owned, &report.turn_id);
                    }
                }
                broadcast_inbox_snapshot(&state_cloned);
            }
            Err(FallbackRunError::Adapter(AdapterError::Cancelled)) => {
                broadcast_inbox_snapshot(&state_cloned);
            }
            Err(err) => {
                let err_msg = redact_sensitive_text(&err.to_string());
                if let Ok(g) = state_cloned.store.lock() {
                    let _ = g.update_thread_state(
                        &thread_id_owned,
                        InboxState::NeedsYou,
                        None,
                        None,
                        None,
                        Utc::now().timestamp(),
                    );
                }
                broadcast_inbox_snapshot(&state_cloned);
                dispatch_outbound_notifications(
                    state_cloned.clone(),
                    "Attention Needed".to_string(),
                    err_msg,
                    thread_id_owned,
                    None,
                );
            }
        }
    });

    Ok(seq)
}

pub fn cancel_thread_turn(state: &WebState, thread_id: &str) -> bool {
    let token = {
        state
            .runtime
            .active_turns
            .lock()
            .ok()
            .and_then(|map| map.get(thread_id).cloned())
    };
    if let Some(tok) = token {
        tok.cancel();
        true
    } else {
        false
    }
}

pub fn redact_pty_snapshot_msg(msg: PtyIpcServerMsg) -> PtyIpcServerMsg {
    match msg {
        PtyIpcServerMsg::Snapshot {
            cols,
            rows,
            lines,
            scrollback_b64,
            alive,
            exit_code,
        } => {
            let safe_lines = lines
                .into_iter()
                .map(|l| redact_sensitive_text(&l))
                .collect();
            let safe_scrollback_b64 = BASE64
                .decode(scrollback_b64.as_bytes())
                .map(|raw| {
                    let txt = String::from_utf8_lossy(&raw);
                    BASE64.encode(redact_sensitive_text(&txt).as_bytes())
                })
                .unwrap_or(scrollback_b64);
            PtyIpcServerMsg::Snapshot {
                cols,
                rows,
                lines: safe_lines,
                scrollback_b64: safe_scrollback_b64,
                alive,
                exit_code,
            }
        }
        other => other,
    }
}

fn default_shell_program(override_prog: Option<String>) -> String {
    if let Some(p) = override_prog.filter(|s| !s.trim().is_empty()) {
        return p;
    }
    if let Some(shell) = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty() && Path::new(s).exists())
    {
        return shell;
    }
    "/bin/sh".to_string()
}

pub fn ensure_thread_pty(
    state: &WebState,
    thread_id: &str,
    cols: Option<u16>,
    rows: Option<u16>,
    program: Option<String>,
    args: Option<Vec<String>>,
) -> Result<PtyIpcServerMsg, (StatusCode, String)> {
    {
        let mut ptys = state.runtime.ptys.lock().expect("ptys mutex");
        if let Some(existing) = ptys.get(thread_id) {
            if existing.supervisor.is_alive() {
                let snap = existing
                    .supervisor
                    .snapshot()
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                return Ok(redact_pty_snapshot_msg(snap));
            }
            ptys.remove(thread_id);
        }
    }

    let (thread, profile_opt) = {
        let g = state.store.lock().expect("vault mutex");
        let thread = g
            .get_thread(thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    format!("thread '{thread_id}' not found"),
                )
            })?;
        if let Some(dest) = &thread.migrated_to_node {
            return Err((
                StatusCode::CONFLICT,
                format!("thread '{thread_id}' is migrated to '{dest}'"),
            ));
        }
        let prof = match &thread.active_profile_id {
            Some(pid) => g.get_profile(pid).ok().flatten(),
            None => None,
        };
        (thread, prof)
    };

    let scope = SecretScope::load_from_home(&state.saif_bot_home, false, true);
    let mut env = match profile_opt {
        Some(prof) => {
            let layout = CapsuleManager::layout_for(
                Path::new(&prof.capsule_dir),
                &prof.profile_id,
                prof.harness,
            );
            layout.harness_env(&scope, &state.saif_bot_home)
        }
        None => {
            let mut m = scope.build_child_env(&state.saif_bot_home, &[]);
            apply_headless_browser_guard(&mut m);
            m
        }
    };
    env.insert("SAIF_THREAD_ID".to_string(), thread.thread_id.clone());
    if let Some(port) = thread.allocated_port {
        env.insert("SAIF_PORT_BASE".to_string(), port.to_string());
        env.insert("PORT".to_string(), port.to_string());
    }

    let cwd = if Path::new(&thread.worktree_path).is_dir() {
        PathBuf::from(&thread.worktree_path)
    } else {
        state.saif_bot_home.clone()
    };

    let sup = PtySupervisor::spawn(PtySessionConfig {
        thread_id: thread.thread_id.clone(),
        program: default_shell_program(program),
        args: args.unwrap_or_default(),
        cwd,
        env,
        cols: cols.unwrap_or(100).max(20),
        rows: rows.unwrap_or(30).max(5),
        scrollback_limit_bytes: 256 * 1024,
    })
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let sock_path = state
        .saif_bot_home
        .join("run")
        .join(format!("{}.sock", thread.thread_id));
    let sock_srv = PtySocketServer::bind(sock_path.clone(), Arc::clone(&sup))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    {
        let sock_str = sock_path.to_string_lossy().into_owned();
        let g = state.store.lock().expect("vault mutex");
        let _ = g.update_thread_state(
            &thread.thread_id,
            thread.inbox_state,
            None,
            None,
            Some(&sock_str),
            Utc::now().timestamp(),
        );
    }

    let sup_bridge = Arc::clone(&sup);
    let state_bridge = state.clone();
    let tid_bridge = thread.thread_id.clone();
    let bridge_task = tokio::spawn(async move {
        let mut rx = sup_bridge.subscribe();
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_prompt_notified: Option<String> = None;

        loop {
            tokio::select! {
                ev = rx.recv() => {
                    match ev {
                        Ok(PtyEvent::Chunk(bytes)) => {
                            let raw_txt = String::from_utf8_lossy(&bytes);
                            let safe_txt = redact_sensitive_text(&raw_txt);
                            let _ = state_bridge.events_tx.send(WsServerEvent::PtyChunk {
                                thread_id: tid_bridge.clone(),
                                bytes_b64: BASE64.encode(safe_txt.as_bytes()),
                            });
                        }
                        Ok(PtyEvent::Exited(_)) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            if let Ok(g) = state_bridge.store.lock() {
                                if let Ok(Some(cur)) = g.get_thread(&tid_bridge) {
                                    if cur.inbox_state == InboxState::Working {
                                        let _ = g.update_thread_state(
                                            &tid_bridge,
                                            InboxState::Done,
                                            None,
                                            None,
                                            None,
                                            Utc::now().timestamp(),
                                        );
                                    }
                                }
                            }
                            broadcast_inbox_snapshot(&state_bridge);
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(snap) = sup_bridge.snapshot() {
                                if let PtyIpcServerMsg::Snapshot { cols, rows, scrollback_b64, .. } = redact_pty_snapshot_msg(snap) {
                                    let _ = state_bridge.events_tx.send(WsServerEvent::PtySnapshot {
                                        thread_id: tid_bridge.clone(),
                                        cols,
                                        rows,
                                        scrollback_b64,
                                    });
                                }
                            }
                        }
                    }
                }
                _ = ticker.tick() => {
                    let (tail, idle_ms) = sup_bridge.tail_line_and_idle_ms();
                    if is_interactive_pty_prompt(&tail, idle_ms) {
                        if last_prompt_notified.as_deref() != Some(&tail) {
                            last_prompt_notified = Some(tail.clone());
                            if let Ok(g) = state_bridge.store.lock() {
                                let _ = g.update_thread_state(
                                    &tid_bridge,
                                    InboxState::NeedsYou,
                                    None,
                                    None,
                                    None,
                                    Utc::now().timestamp(),
                                );
                            }
                            broadcast_inbox_snapshot(&state_bridge);
                            dispatch_outbound_notifications(
                                state_bridge.clone(),
                                "PTY Input Needed".to_string(),
                                tail,
                                tid_bridge.clone(),
                                None,
                            );
                        }
                    } else if idle_ms < 2000 && !tail.trim().is_empty() {
                        last_prompt_notified = None;
                    }
                }
            }
        }
    });

    let snap = sup
        .snapshot()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let safe_snap = redact_pty_snapshot_msg(snap);

    {
        let mut ptys = state.runtime.ptys.lock().expect("ptys mutex");
        ptys.insert(
            thread.thread_id.clone(),
            ManagedPty {
                supervisor: sup,
                socket_path: sock_path,
                _socket_server: sock_srv,
                bridge_task,
            },
        );
    }

    if let PtyIpcServerMsg::Snapshot {
        cols,
        rows,
        ref scrollback_b64,
        ..
    } = safe_snap
    {
        let _ = state.events_tx.send(WsServerEvent::PtySnapshot {
            thread_id: thread.thread_id,
            cols,
            rows,
            scrollback_b64: scrollback_b64.clone(),
        });
    }

    Ok(safe_snap)
}

pub fn pty_snapshot_for_thread(state: &WebState, thread_id: &str) -> Option<PtyIpcServerMsg> {
    let ptys = state.runtime.ptys.lock().ok()?;
    let entry = ptys.get(thread_id)?;
    entry
        .supervisor
        .snapshot()
        .ok()
        .map(redact_pty_snapshot_msg)
}

pub fn list_alive_pty_snapshots(state: &WebState) -> Vec<WsServerEvent> {
    let Ok(ptys) = state.runtime.ptys.lock() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (tid, entry) in ptys.iter() {
        if entry.supervisor.is_alive() {
            if let Ok(snap) = entry.supervisor.snapshot() {
                if let PtyIpcServerMsg::Snapshot {
                    cols,
                    rows,
                    scrollback_b64,
                    ..
                } = redact_pty_snapshot_msg(snap)
                {
                    out.push(WsServerEvent::PtySnapshot {
                        thread_id: tid.clone(),
                        cols,
                        rows,
                        scrollback_b64,
                    });
                }
            }
        }
    }
    out
}

pub fn handle_pty_input(
    state: &WebState,
    thread_id: &str,
    bytes_b64: &str,
) -> Result<(), (StatusCode, String)> {
    let bytes = BASE64
        .decode(bytes_b64.as_bytes())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid bytes_b64: {e}")))?;
    ensure_thread_pty(state, thread_id, None, None, None, None)?;
    let sup = {
        let ptys = state.runtime.ptys.lock().expect("ptys mutex");
        ptys.get(thread_id)
            .map(|p| Arc::clone(&p.supervisor))
            .ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "pty disappeared after start".to_string(),
                )
            })?
    };
    sup.write_input(&bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub fn handle_pty_resize(
    state: &WebState,
    thread_id: &str,
    cols: u16,
    rows: u16,
) -> Result<(), (StatusCode, String)> {
    let sup = {
        let ptys = state.runtime.ptys.lock().expect("ptys mutex");
        ptys.get(thread_id).map(|p| Arc::clone(&p.supervisor))
    };
    if let Some(sup) = sup {
        sup.resize(cols, rows)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(())
}

pub fn spawn_post_approval_executor(
    state: WebState,
    rec: ApprovalRequestRecord,
    rx: oneshot::Receiver<ApprovalDecision>,
) {
    tokio::spawn(async move {
        let Ok(ApprovalDecision::Approve) = rx.await else {
            return;
        };
        let payload: Value = serde_json::from_str(&rec.payload_json).unwrap_or(Value::Null);
        let thread_opt = {
            state
                .store
                .lock()
                .ok()
                .and_then(|g| g.get_thread(&rec.thread_id).ok().flatten())
        };
        let Some(thread) = thread_opt else {
            let _ = state.events_tx.send(WsServerEvent::ApprovalResolved {
                approval_id: rec.approval_id,
                thread_id: rec.thread_id,
                status: "execution_failed".to_string(),
                detail: Some("thread not found".to_string()),
            });
            return;
        };

        let result: Result<String, String> = match rec.kind {
            ApprovalKind::GitPush => {
                let branch = payload["branch"]
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| thread.branch_name.clone());
                let remote = payload["remote"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("origin")
                    .to_string();
                let wt = thread.worktree_path.clone();
                let r_clone = remote.clone();
                let b_clone = branch.clone();
                match tokio::task::spawn_blocking(move || {
                    push_branch(Path::new(&wt), &r_clone, &b_clone)
                })
                .await
                {
                    Ok(Ok(_)) => Ok(format!("Pushed branch {branch} to {remote}")),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            ApprovalKind::PrCreate => {
                let branch = payload["branch"]
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| thread.branch_name.clone());
                let title = payload["title"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("{}: {}", thread.title, branch));
                let body = payload["body"].as_str().unwrap_or("").to_string();
                let wt = thread.worktree_path.clone();
                match tokio::task::spawn_blocking(move || {
                    create_pull_request(Path::new(&wt), &branch, &title, &body)
                })
                .await
                {
                    Ok(Ok(url)) => Ok(if url.is_empty() {
                        "Created pull request".to_string()
                    } else {
                        url
                    }),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            ApprovalKind::MoveThread => {
                cancel_thread_turn(&state, &thread.thread_id);
                execute_approved_move(&state, &thread, &payload).await
            }
            ApprovalKind::ToolExec => Ok("Approved tool execution".to_string()),
        };

        let (status, detail) = match result {
            Ok(msg) => ("executed".to_string(), Some(redact_sensitive_text(&msg))),
            Err(err) => (
                "execution_failed".to_string(),
                Some(redact_sensitive_text(&err)),
            ),
        };
        let _ = state.events_tx.send(WsServerEvent::ApprovalResolved {
            approval_id: rec.approval_id,
            thread_id: rec.thread_id,
            status,
            detail,
        });
        broadcast_inbox_snapshot(&state);
    });
}

async fn execute_approved_move(
    state: &WebState,
    thread: &ThreadRecord,
    payload: &Value,
) -> Result<String, String> {
    let target_node_id = payload["target_node_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing target_node_id in approval payload".to_string())?;
    let remote_repo = payload["remote_repo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&thread.repo_root);

    let target_addr = match payload["target_addr"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(a) => a.to_string(),
        None => {
            let node_opt = state
                .store
                .lock()
                .ok()
                .and_then(|g| g.get_node(target_node_id).ok().flatten());
            let node = node_opt.ok_or_else(|| {
                format!("target node '{target_node_id}' not found in SQLite nodes")
            })?;
            if node.tailscale_ip.trim().is_empty() {
                return Err(format!(
                    "target node '{target_node_id}' has no tailscale_ip recorded"
                ));
            }
            if node.tailscale_ip.contains(':') && !node.tailscale_ip.starts_with('[') {
                format!("[{}]:{}", node.tailscale_ip, state.config.mesh_bind_port)
            } else {
                format!("{}:{}", node.tailscale_ip, state.config.mesh_bind_port)
            }
        }
    };

    let (self_id, cluster_secret, key_b64) = match state.runtime.get_mesh_credentials() {
        Some(creds) => (
            creds.node_id,
            creds.cluster_secret,
            creds.node_key_pkcs8_b64,
        ),
        None => {
            let scope = SecretScope::load_from_home(&state.saif_bot_home, false, true);
            let secret = scope
                .get_secret("SAIF_BOT_MESH_SECRET")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "SAIF_BOT_MESH_SECRET not configured on web daemon".to_string())?;
            let key_b64 = scope.get_secret("SAIF_BOT_MESH_NODE_KEY");
            (thread.owner_node_id.clone(), secret, key_b64)
        }
    };

    let node_key = key_b64
        .as_deref()
        .and_then(|raw| NodeIdentityKey::from_pkcs8_b64(raw).ok());
    let client = MeshClient::new(self_id, cluster_secret, node_key).map_err(|e| e.to_string())?;
    let outcome = MoveThreadCoordinator::move_thread(
        &state.store,
        &client,
        MoveThreadParams {
            saif_bot_home: &state.saif_bot_home,
            thread_id: &thread.thread_id,
            target_node_id,
            target_addr: &target_addr,
            remote_repo_path: remote_repo,
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    Ok(format!(
        "Moved to {} (remote_thread={}, port={})",
        outcome.to_node_id, outcome.remote_thread_id, outcome.remote_allocated_port
    ))
}
