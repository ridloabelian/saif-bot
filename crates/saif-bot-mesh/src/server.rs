use crate::auth::{verify_signed_request, NonceReplayCache, DEFAULT_MAX_SKEW_SECS};
use crate::discovery::validate_mesh_bind_addr;
use crate::error::MeshError;
use crate::protocol::{
    DelegateTaskRequest, DelegateTaskResponse, MeshPingResponse, MoveAbortRequest,
    MoveAbortResponse, MoveCommitResponse, MovePrepareRequest, MovePrepareResponse,
    ThreadMigrationSnapshot,
};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use saif_bot_core::rpc::TurnDeltaKind;
use saif_bot_core::{
    atomic_write_bytes, redact_sensitive_text, HarnessKind, InboxState, NodeSnapshot, NodeStatus,
    SaifBotConfig, ThreadMode, WsServerEvent,
};
use saif_bot_git::{
    ensure_commit_available, verify_and_apply_patch_bundle_with_snapshot, WorktreeManager,
    MAX_MIGRATION_BUNDLE_BYTES,
};
use saif_bot_runtime::{
    read_host_memory, run_mcp_audit_optional, AdapterError, AdapterEvent, AdapterFactory,
    AdmissionDecision, DefaultAdapterFactory, FallbackExecutor, FallbackHandoffEvent,
    FallbackRunError, HostMemorySnapshot, SaifGuard,
};
use saif_bot_vault::{
    CandidateProfile, DiffAnnotationRecord, FallbackFsm, NewThreadRecord, NewTurnRecord,
    SecretScope, ThreadMigrationRecord, VaultStore,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const HEADER_MIGRATION_ID: &str = "x-saif-migration-id";
pub const HEADER_PATCH_SHA256: &str = "x-saif-patch-sha256";

#[derive(Debug, Clone)]
pub struct MeshServerConfig {
    pub node_id: String,
    pub hostname: String,
    pub bind_addr: String,
    pub cluster_secret: String,
    pub allow_loopback_for_tests: bool,
    pub max_sessions: u32,
    pub max_skew_secs: i64,
    pub allowed_peer_ips: Option<Vec<IpAddr>>,
    pub trusted_node_pubkeys: HashMap<String, String>,
    pub warm_repos: Vec<PathBuf>,
    pub memory_override_for_tests: Option<HostMemorySnapshot>,
}

impl Default for MeshServerConfig {
    fn default() -> Self {
        Self {
            node_id: "local".to_string(),
            hostname: "saif-group".to_string(),
            bind_addr: "127.0.0.1:7420".to_string(),
            cluster_secret: String::new(),
            allow_loopback_for_tests: false,
            max_sessions: 4,
            max_skew_secs: DEFAULT_MAX_SKEW_SECS,
            allowed_peer_ips: None,
            trusted_node_pubkeys: HashMap::new(),
            warm_repos: Vec::new(),
            memory_override_for_tests: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StagedMigration {
    pub req: MovePrepareRequest,
    pub bundle_path: Option<PathBuf>,
    pub created_at: i64,
}

#[derive(Clone)]
pub struct MeshState {
    pub saif_bot_home: PathBuf,
    pub config: SaifBotConfig,
    pub mesh_config: MeshServerConfig,
    pub store: Arc<Mutex<VaultStore>>,
    pub replay_cache: Arc<NonceReplayCache>,
    pub staged_migrations: Arc<Mutex<HashMap<String, StagedMigration>>>,
    pub adapter_factory: Arc<dyn AdapterFactory>,
    pub events_tx: Option<broadcast::Sender<WsServerEvent>>,
}

impl MeshState {
    pub fn new(
        saif_bot_home: PathBuf,
        config: SaifBotConfig,
        mesh_config: MeshServerConfig,
        store: Arc<Mutex<VaultStore>>,
    ) -> Self {
        Self {
            saif_bot_home,
            config,
            mesh_config,
            store,
            replay_cache: Arc::new(NonceReplayCache::new()),
            staged_migrations: Arc::new(Mutex::new(HashMap::new())),
            adapter_factory: Arc::new(DefaultAdapterFactory),
            events_tx: None,
        }
    }

    pub fn with_adapter_factory(mut self, factory: Arc<dyn AdapterFactory>) -> Self {
        self.adapter_factory = factory;
        self
    }

    pub fn with_events_tx(mut self, tx: broadcast::Sender<WsServerEvent>) -> Self {
        self.events_tx = Some(tx);
        self
    }
}

pub fn build_mesh_router(state: MeshState) -> Router {
    Router::new()
        .route("/mesh/v1/ping", get(handle_ping))
        .route("/mesh/v1/delegate", post(handle_delegate))
        .route("/mesh/v1/move/prepare", post(handle_move_prepare))
        .route(
            "/mesh/v1/move/transfer",
            post(handle_move_transfer).layer(DefaultBodyLimit::max(MAX_MIGRATION_BUNDLE_BYTES)),
        )
        .route("/mesh/v1/move/abort", post(handle_move_abort))
        .with_state(state)
}

/// Bind Mesh RPC listener (Tailscale IP only unless test loopback opted in) and serve until shutdown.
pub async fn serve_mesh(
    state: MeshState,
    shutdown: CancellationToken,
) -> Result<SocketAddr, MeshError> {
    let (addr, handle) = spawn_mesh_server(state, shutdown).await?;
    handle
        .await
        .map_err(|e| MeshError::Io(std::io::Error::other(e.to_string())))??;
    Ok(addr)
}

/// Bind Mesh RPC listener first so ephemeral ports (`:0`) are immediately known, then spawn server task.
pub async fn spawn_mesh_server(
    state: MeshState,
    shutdown: CancellationToken,
) -> Result<(SocketAddr, JoinHandle<Result<(), MeshError>>), MeshError> {
    if state.mesh_config.cluster_secret.trim().is_empty() {
        return Err(MeshError::Unauthorized(
            "SAIF_BOT_MESH_SECRET must be non-empty".into(),
        ));
    }
    let addr: SocketAddr =
        state
            .mesh_config
            .bind_addr
            .parse()
            .map_err(
                |e: std::net::AddrParseError| MeshError::InvalidBindAddress {
                    addr: state.mesh_config.bind_addr.clone(),
                    reason: e.to_string(),
                },
            )?;
    validate_mesh_bind_addr(addr, state.mesh_config.allow_loopback_for_tests)?;

    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_mesh_router(state);

    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        })
        .await
        .map_err(MeshError::Io)
    });

    Ok((local_addr, handle))
}

fn verify_peer_and_auth(
    state: &MeshState,
    peer_ip: IpAddr,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String, Response> {
    let ip_allowed = match &state.mesh_config.allowed_peer_ips {
        Some(list) => list.contains(&peer_ip),
        None => {
            crate::discovery::is_tailscale_ip(peer_ip)
                || (state.mesh_config.allow_loopback_for_tests && peer_ip.is_loopback())
        }
    };
    if !ip_allowed {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            &format!("peer IP {peer_ip} is not permitted on mesh listener"),
        ));
    }

    verify_signed_request(
        headers,
        method,
        path,
        body,
        &state.mesh_config.cluster_secret,
        &state.mesh_config.trusted_node_pubkeys,
        &state.replay_cache,
        Utc::now().timestamp(),
        state.mesh_config.max_skew_secs,
    )
    .map_err(|e| err_resp(StatusCode::UNAUTHORIZED, &e.to_string()))
}

fn err_resp(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn read_node_memory(state: &MeshState) -> Result<HostMemorySnapshot, MeshError> {
    if let Some(m) = &state.mesh_config.memory_override_for_tests {
        return Ok(*m);
    }
    Ok(read_host_memory()?)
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

fn ensure_self_node_row(
    store: &VaultStore,
    mesh_cfg: &MeshServerConfig,
    mem: &HostMemorySnapshot,
    active_sessions: u32,
) -> Result<(), MeshError> {
    let bind_ip = mesh_cfg
        .bind_addr
        .parse::<SocketAddr>()
        .map(|s| s.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    let now = Utc::now().timestamp();
    let existing = store.get_node(&mesh_cfg.node_id)?;
    let snap = NodeSnapshot {
        node_id: mesh_cfg.node_id.clone(),
        hostname: mesh_cfg.hostname.clone(),
        magic_dns: existing
            .as_ref()
            .map(|n| n.magic_dns.clone())
            .unwrap_or_else(|| mesh_cfg.hostname.clone()),
        tailscale_ip: existing
            .as_ref()
            .map(|n| n.tailscale_ip.clone())
            .filter(|ip| !ip.is_empty())
            .unwrap_or(bind_ip),
        os: std::env::consts::OS.to_string(),
        total_ram_mb: mem.total_mb(),
        avail_ram_mb: mem.available_mb(),
        active_sessions,
        max_sessions: mesh_cfg.max_sessions,
        status: NodeStatus::Online,
        last_heartbeat_at: now,
    };
    store.upsert_node(&snap)?;
    Ok(())
}

fn active_session_count(store: &VaultStore) -> Result<u32, MeshError> {
    let threads = store.list_threads()?;
    let active = threads
        .into_iter()
        .filter(|t| t.migrated_to_node.is_none() && t.inbox_state != InboxState::Idle)
        .count();
    Ok(u32::try_from(active).unwrap_or(u32::MAX))
}

async fn handle_ping(
    State(state): State<MeshState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) =
        verify_peer_and_auth(&state, peer.ip(), &headers, "GET", "/mesh/v1/ping", b"")
    {
        return resp;
    }

    let mem = match read_node_memory(&state) {
        Ok(m) => m,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let (active_sessions, online_profiles) = {
        let g = state.store.lock().expect("vault mutex");
        let active = active_session_count(&g).unwrap_or(0);
        let profs = g
            .list_profiles()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.state.is_routable())
            .count();
        let _ = ensure_self_node_row(&g, &state.mesh_config, &mem, active);
        (active, profs)
    };

    let warm_repos = state
        .mesh_config
        .warm_repos
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    Json(MeshPingResponse {
        node_id: state.mesh_config.node_id,
        hostname: state.mesh_config.hostname,
        os: std::env::consts::OS.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        memory: mem,
        active_sessions,
        max_sessions: state.mesh_config.max_sessions,
        online_profiles,
        warm_repos,
    })
    .into_response()
}

async fn handle_delegate(
    State(state): State<MeshState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_peer_and_auth(
        &state,
        peer.ip(),
        &headers,
        "POST",
        "/mesh/v1/delegate",
        &body,
    ) {
        return resp;
    }

    let req: DelegateTaskRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, &format!("invalid payload: {e}")),
    };

    let mem = match read_node_memory(&state) {
        Ok(m) => m,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let (def_cfg, def_mcp) = default_mcp_paths();
    let mcp = match run_mcp_audit_optional(
        &def_cfg,
        &def_mcp,
        state.config.guard.mcp_warn_mb,
        state.config.guard.mcp_warn_procs,
    ) {
        Ok(m) => m,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let decision = SaifGuard::evaluate(req.harness, &mem, &mcp, &[], &state.config.guard);
    match &decision {
        AdmissionDecision::RejectBackpressure { reason, .. }
        | AdmissionDecision::OffloadRemote { reason, .. } => {
            return err_resp(StatusCode::SERVICE_UNAVAILABLE, reason);
        }
        AdmissionDecision::AdmitLocal { .. } | AdmissionDecision::AdmitSlimMcp { .. } => {}
    }

    let repo_path = Path::new(&req.repo_root);
    if !repo_path.is_dir() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            &format!(
                "target repo '{}' does not exist on this node",
                req.repo_root
            ),
        );
    }

    let thread_id = format!("thr-{}", &Uuid::new_v4().to_string()[..12]);
    let used_ports = {
        let g = state.store.lock().expect("vault mutex");
        g.allocated_ports().unwrap_or_default()
    };

    let lease = match WorktreeManager::create_worktree(
        &state.saif_bot_home,
        repo_path,
        &thread_id,
        &req.title,
        &used_ports,
    ) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    let now = Utc::now().timestamp();
    let repo_root_str = lease.repo_root.to_string_lossy().into_owned();
    let wt_str = lease.worktree_path.to_string_lossy().into_owned();
    let turn_id = format!("turn-{}", &Uuid::new_v4().to_string()[..12]);

    let exec_plan = {
        let g = state.store.lock().expect("vault mutex");
        let active = active_session_count(&g).unwrap_or(0);
        if let Err(e) = ensure_self_node_row(&g, &state.mesh_config, &mem, active) {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }

        let valid_profile = req
            .profile_id
            .as_deref()
            .filter(|pid| g.get_profile(pid).ok().flatten().is_some());

        let profiles = g.list_profiles().unwrap_or_default();
        let preferred_match = req
            .profile_id
            .as_deref()
            .and_then(|pid| {
                profiles.iter().find(|p| {
                    p.profile_id == pid
                        && p.state.is_routable()
                        && p.active_leases < p.max_concurrent
                        && p.cooldown_until.map(|u| u <= now).unwrap_or(true)
                })
            })
            .map(|p| p.profile_id.clone());

        let harness_match = preferred_match.or_else(|| {
            profiles
                .iter()
                .find(|p| {
                    p.harness == req.harness
                        && p.state.is_routable()
                        && p.active_leases < p.max_concurrent
                        && p.cooldown_until.map(|u| u <= now).unwrap_or(true)
                })
                .map(|p| p.profile_id.clone())
        });

        let any_routable = harness_match.or_else(|| {
            let candidates: Vec<CandidateProfile> = profiles
                .iter()
                .cloned()
                .map(|record| CandidateProfile {
                    record,
                    min_quota_fraction: None,
                })
                .collect();
            FallbackFsm::select_next(&candidates, None, &state.config.fallback, now)
                .map(|c| c.record.profile_id.clone())
        });

        let initial_profile = valid_profile.or(any_routable.as_deref());

        if let Err(e) = g.create_thread(NewThreadRecord {
            thread_id: &thread_id,
            title: &req.title,
            repo_root: &repo_root_str,
            worktree_path: &wt_str,
            branch_name: &lease.branch_name,
            base_commit_sha: &lease.base_commit_sha,
            allocated_port: Some(lease.port_base),
            owner_node_id: &state.mesh_config.node_id,
            active_profile_id: initial_profile,
            harness: req.harness,
            inbox_state: InboxState::Working,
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
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }

        if any_routable.is_none() {
            let profile_label = valid_profile.unwrap_or("delegated");
            if let Err(e) = g.insert_turn_record(NewTurnRecord {
                turn_id: &turn_id,
                thread_id: &thread_id,
                seq: 1,
                profile_id: profile_label,
                harness: req.harness,
                user_prompt: &req.prompt,
                started_at: now,
            }) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
            }
            None
        } else {
            any_routable.map(|pref| {
                (
                    thread_id.clone(),
                    pref,
                    req.prompt.clone(),
                    lease.worktree_path.clone(),
                )
            })
        }
    };

    if let Some((exec_tid, pref_pid, exec_prompt, exec_cwd)) = exec_plan {
        let state_bg = state.clone();
        tokio::spawn(async move {
            let scope = SecretScope::load_from_home(&state_bg.saif_bot_home, false, true);
            let (ad_tx, mut ad_rx) = mpsc::unbounded_channel::<AdapterEvent>();
            let (ho_tx, mut ho_rx) = mpsc::unbounded_channel::<FallbackHandoffEvent>();

            let ev_ad = state_bg.events_tx.clone();
            let tid_ad = exec_tid.clone();
            let ad_fwd = tokio::spawn(async move {
                while let Some(ev) = ad_rx.recv().await {
                    let Some(tx) = &ev_ad else {
                        continue;
                    };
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
                        let _ = tx.send(WsServerEvent::TurnDelta {
                            thread_id: tid_ad.clone(),
                            turn_id: "delegated-seq-1".to_string(),
                            kind,
                            payload: redact_sensitive_text(&payload),
                        });
                    }
                }
            });

            let ev_ho = state_bg.events_tx.clone();
            let ho_fwd = tokio::spawn(async move {
                while let Some(ho) = ho_rx.recv().await {
                    if let Some(tx) = &ev_ho {
                        let _ = tx.send(WsServerEvent::FallbackHandoff {
                            thread_id: ho.thread_id,
                            from_profile: ho.from_profile,
                            to_profile: ho.to_profile,
                            reason: ho.reason,
                            cooldown_until: ho.cooldown_until,
                        });
                    }
                }
            });

            let exec = FallbackExecutor {
                store: Arc::clone(&state_bg.store),
                policy: &state_bg.config.fallback,
                factory: state_bg.adapter_factory.as_ref(),
                saif_bot_home: &state_bg.saif_bot_home,
                scope: &scope,
            };

            let res = exec
                .execute_turn(
                    &exec_tid,
                    1,
                    Some(&pref_pid),
                    None,
                    &exec_prompt,
                    &exec_cwd,
                    4,
                    ad_tx,
                    Some(ho_tx),
                    CancellationToken::new(),
                )
                .await;

            let _ = ad_fwd.await;
            let _ = ho_fwd.await;

            if let Err(err) = res {
                if !matches!(err, FallbackRunError::Adapter(AdapterError::Cancelled)) {
                    if let Ok(g) = state_bg.store.lock() {
                        let _ = g.update_thread_state(
                            &exec_tid,
                            InboxState::NeedsYou,
                            None,
                            None,
                            None,
                            Utc::now().timestamp(),
                        );
                    }
                }
            }

            if let Some(tx) = &state_bg.events_tx {
                let threads: Vec<_> = state_bg
                    .store
                    .lock()
                    .ok()
                    .and_then(|g| g.list_threads().ok())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| t.to_summary())
                    .collect();
                let _ = tx.send(WsServerEvent::InboxSnapshot { threads });
            }
        });
    }

    (
        StatusCode::CREATED,
        Json(DelegateTaskResponse {
            node_id: state.mesh_config.node_id,
            thread_id,
            branch_name: lease.branch_name,
            worktree_path: wt_str,
            allocated_port: lease.port_base,
            admission: decision,
        }),
    )
        .into_response()
}

async fn handle_move_prepare(
    State(state): State<MeshState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_peer_and_auth(
        &state,
        peer.ip(),
        &headers,
        "POST",
        "/mesh/v1/move/prepare",
        &body,
    ) {
        return resp;
    }

    let req: MovePrepareRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, &format!("invalid payload: {e}")),
    };

    if req.patch_bytes as usize >= MAX_MIGRATION_BUNDLE_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "migration bundle exceeds hard 50 MiB limit",
        );
    }

    let repo_path = Path::new(&req.repo_root);
    if !repo_path.is_dir() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            &format!("target repo '{}' does not exist", req.repo_root),
        );
    }

    match ensure_commit_available(repo_path, &req.base_commit_sha) {
        Ok(true) => {}
        Ok(false) => {
            return err_resp(
                StatusCode::CONFLICT,
                &format!(
                    "base commit '{}' is missing in repo '{}'",
                    req.base_commit_sha, req.repo_root
                ),
            );
        }
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, &e.to_string()),
    }

    let mem = match read_node_memory(&state) {
        Ok(m) => m,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let avail = mem.available_mb();
    let reserve = state.config.guard.safety_reserve_mb;
    if avail < reserve {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("target node RAM ({avail} MiB) below safety reserve ({reserve} MiB)"),
        );
    }

    {
        let mut staged = state.staged_migrations.lock().expect("staged mutex");
        staged.insert(
            req.migration_id.clone(),
            StagedMigration {
                req: req.clone(),
                bundle_path: None,
                created_at: Utc::now().timestamp(),
            },
        );
    }

    Json(MovePrepareResponse {
        migration_id: req.migration_id,
        accepted: true,
        target_node_id: state.mesh_config.node_id,
    })
    .into_response()
}

async fn handle_move_transfer(
    State(state): State<MeshState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_peer_and_auth(
        &state,
        peer.ip(),
        &headers,
        "POST",
        "/mesh/v1/move/transfer",
        &body,
    ) {
        return resp;
    }

    let migration_id = match headers
        .get(HEADER_MIGRATION_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => id.to_string(),
        None => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "missing X-Saif-Migration-Id header",
            )
        }
    };
    let expected_sha = match headers
        .get(HEADER_PATCH_SHA256)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "missing X-Saif-Patch-Sha256 header",
            )
        }
    };

    if body.len() >= MAX_MIGRATION_BUNDLE_BYTES {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "migration bundle exceeds hard 50 MiB limit",
        );
    }

    let staged = {
        let mut map = state.staged_migrations.lock().expect("staged mutex");
        match map.remove(&migration_id) {
            Some(s) => s,
            None => {
                return err_resp(
                    StatusCode::NOT_FOUND,
                    &format!("no prepared migration '{migration_id}'"),
                )
            }
        }
    };

    let migrations_dir = state.saif_bot_home.join("migrations");
    if let Err(e) = fs::create_dir_all(&migrations_dir) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    let bundle_path = migrations_dir.join(format!("in-{migration_id}.tar.gz"));
    if let Err(e) = atomic_write_bytes(&bundle_path, &body, false) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }

    let remote_thread_id = format!("thr-{}", &Uuid::new_v4().to_string()[..12]);
    let used_ports = {
        let g = state.store.lock().expect("vault mutex");
        g.allocated_ports().unwrap_or_default()
    };

    let lease = match WorktreeManager::create_worktree_at_ref(
        &state.saif_bot_home,
        Path::new(&staged.req.repo_root),
        &remote_thread_id,
        &staged.req.title,
        &staged.req.base_commit_sha,
        &used_ports,
    ) {
        Ok(l) => l,
        Err(e) => {
            let _ = fs::remove_file(&bundle_path);
            return err_resp(StatusCode::BAD_REQUEST, &e.to_string());
        }
    };

    let applied = match verify_and_apply_patch_bundle_with_snapshot(
        &lease.worktree_path,
        &bundle_path,
        &expected_sha,
    ) {
        Ok(a) => a,
        Err(e) => {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            let _ = fs::remove_file(&bundle_path);
            return err_resp(StatusCode::BAD_REQUEST, &e.to_string());
        }
    };
    let _ = fs::remove_file(&bundle_path);

    let snapshot: ThreadMigrationSnapshot =
        match serde_json::from_str(&applied.thread_snapshot_json) {
            Ok(s) => s,
            Err(e) => {
                let _ = WorktreeManager::prune_worktree(
                    &lease.repo_root,
                    &lease.worktree_path,
                    &lease.branch_name,
                    true,
                );
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid thread_snapshot.json: {e}"),
                );
            }
        };

    let mem = match read_node_memory(&state) {
        Ok(m) => m,
        Err(e) => {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    };
    let now = Utc::now().timestamp();
    let repo_root_str = lease.repo_root.to_string_lossy().into_owned();
    let wt_str = lease.worktree_path.to_string_lossy().into_owned();

    {
        let g = state.store.lock().expect("vault mutex");
        let active = active_session_count(&g).unwrap_or(0);
        if let Err(e) = ensure_self_node_row(&g, &state.mesh_config, &mem, active) {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }

        // Do not reuse source `active_profile_id` directly because capsule lives on origin node.
        let res = hydrate_target_thread(
            &g,
            &remote_thread_id,
            &staged.req,
            &state.mesh_config.node_id,
            &repo_root_str,
            &wt_str,
            &lease.branch_name,
            &lease.base_commit_sha,
            lease.port_base,
            &snapshot,
            &applied.meta.patch_sha256,
            applied.meta.bundle_bytes as u64,
            now,
        );
        if let Err(e) = res {
            let _ = WorktreeManager::prune_worktree(
                &lease.repo_root,
                &lease.worktree_path,
                &lease.branch_name,
                true,
            );
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
    }

    Json(MoveCommitResponse {
        migration_id,
        committed: true,
        remote_node_id: state.mesh_config.node_id,
        remote_thread_id,
        remote_worktree_path: wt_str,
        remote_branch_name: lease.branch_name,
        allocated_port: lease.port_base,
        meta: applied.meta,
    })
    .into_response()
}

#[allow(clippy::too_many_arguments)]
fn hydrate_target_thread(
    store: &VaultStore,
    remote_thread_id: &str,
    req: &MovePrepareRequest,
    dest_node_id: &str,
    repo_root: &str,
    worktree_path: &str,
    branch_name: &str,
    base_commit_sha: &str,
    allocated_port: u16,
    snapshot: &ThreadMigrationSnapshot,
    patch_sha256: &str,
    patch_bytes: u64,
    now_epoch: i64,
) -> Result<(), MeshError> {
    store.create_thread(NewThreadRecord {
        thread_id: remote_thread_id,
        title: &snapshot.thread.title,
        repo_root,
        worktree_path,
        branch_name,
        base_commit_sha,
        allocated_port: Some(allocated_port),
        owner_node_id: dest_node_id,
        active_profile_id: None,
        harness: snapshot.thread.harness,
        inbox_state: InboxState::Done,
        mode_preference: snapshot.thread.mode_preference,
        pty_socket_path: None,
        created_at: now_epoch,
    })?;

    for turn in &snapshot.turns {
        store.hydrate_migrated_turn(turn, remote_thread_id)?;
    }
    for ev in &snapshot.turn_events {
        store.append_turn_event(
            &ev.turn_id,
            remote_thread_id,
            &ev.event_kind,
            &ev.payload_json,
            ev.created_at,
        )?;
    }
    for ann in &snapshot.annotations {
        let mut cloned: DiffAnnotationRecord = ann.clone();
        cloned.thread_id = remote_thread_id.to_string();
        store.add_diff_annotation(&cloned)?;
    }

    store.insert_thread_migration(&ThreadMigrationRecord {
        migration_id: req.migration_id.clone(),
        thread_id: remote_thread_id.to_string(),
        from_node_id: req.from_node_id.clone(),
        to_node_id: dest_node_id.to_string(),
        patch_sha256: patch_sha256.to_string(),
        patch_bytes,
        state: "committed".to_string(),
        created_at: now_epoch,
    })?;

    Ok(())
}

async fn handle_move_abort(
    State(state): State<MeshState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = verify_peer_and_auth(
        &state,
        peer.ip(),
        &headers,
        "POST",
        "/mesh/v1/move/abort",
        &body,
    ) {
        return resp;
    }

    let req: MoveAbortRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, &format!("invalid payload: {e}")),
    };

    let removed = {
        let mut map = state.staged_migrations.lock().expect("staged mutex");
        map.remove(&req.migration_id)
    };
    if let Some(staged) = removed {
        if let Some(path) = staged.bundle_path {
            let _ = fs::remove_file(path);
        }
    }

    Json(MoveAbortResponse {
        migration_id: req.migration_id,
        aborted: true,
    })
    .into_response()
}

pub fn format_mesh_base_url(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

/// Normalize host:port or URL into an HTTP base URL without trailing slash.
pub fn normalize_mesh_base_url(addr_or_url: &str) -> String {
    let trimmed = addr_or_url.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

#[allow(dead_code)]
fn _unused_harness_ref(_: HarnessKind) {}
