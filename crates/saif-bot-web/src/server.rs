use crate::approval::{ApprovalBroker, ApprovalError};
use crate::assets::{DASHBOARD_CSP, INDEX_HTML, MANIFEST_JSON, PWA_WASM_BYTES, SERVICE_WORKER_JS};
use crate::runtime::{
    broadcast_inbox_snapshot, cancel_thread_turn, create_managed_thread,
    dispatch_outbound_notifications, ensure_thread_pty, handle_pty_input, handle_pty_resize,
    list_alive_pty_snapshots, pty_snapshot_for_thread, spawn_post_approval_executor,
    start_thread_turn, MeshRuntimeCreds, RuntimeRegistry,
};
use crate::telegram::{TelegramApprovalAdapter, TelegramConfig};
use crate::vapid::{VapidKeys, VapidPushClient};
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path as AxumPath, Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use ring::digest::{digest, SHA256};
use saif_bot_core::{
    redact_sensitive_text, ApprovalDecision, ApprovalKind, DiffAnnotationPayload, GitActionKind,
    HarnessKind, SaifBotConfig, WsClientFrame, WsServerEvent,
};
use saif_bot_git::{collect_worktree_diff, format_diff_review_prompt, stage_and_commit};
use saif_bot_runtime::{
    read_host_memory, run_mcp_audit_optional, AdapterFactory, HostMemorySnapshot, SaifGuard,
};
use saif_bot_vault::{DiffAnnotationRecord, PushSubscriptionRecord, VaultStore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum WebError {
    #[error("refusing to bind non-loopback address '{0}' without allow_non_loopback=true")]
    NonLoopbackBindRefused(String),
    #[error("invalid bind address '{addr}': {source}")]
    InvalidBindAddr {
        addr: String,
        #[source]
        source: std::net::AddrParseError,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct WebConfig {
    pub bind_addr: String,
    pub auth_token: String,
    pub trust_tailscale_header: bool,
    pub allow_non_loopback: bool,
    pub vapid_keys: Option<VapidKeys>,
    pub telegram: Option<TelegramConfig>,
    pub memory_override_for_tests: Option<HostMemorySnapshot>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:7421".to_string(),
            auth_token: Uuid::new_v4().to_string(),
            trust_tailscale_header: false,
            allow_non_loopback: false,
            vapid_keys: None,
            telegram: None,
            memory_override_for_tests: None,
        }
    }
}

#[derive(Clone)]
pub struct WebState {
    pub saif_bot_home: PathBuf,
    pub config: SaifBotConfig,
    pub web_config: WebConfig,
    pub store: Arc<Mutex<VaultStore>>,
    pub broker: Arc<ApprovalBroker>,
    pub events_tx: broadcast::Sender<WsServerEvent>,
    pub push_client: Option<VapidPushClient>,
    pub telegram_adapter: Option<TelegramApprovalAdapter>,
    pub runtime: Arc<RuntimeRegistry>,
}

impl WebState {
    pub fn new(
        saif_bot_home: PathBuf,
        config: SaifBotConfig,
        web_config: WebConfig,
        store: Arc<Mutex<VaultStore>>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        let broker = Arc::new(ApprovalBroker::new(Arc::clone(&store), events_tx.clone()));
        let push_client = web_config
            .vapid_keys
            .clone()
            .and_then(|keys| VapidPushClient::new(keys).ok());
        let telegram_adapter = web_config
            .telegram
            .clone()
            .and_then(|tg| TelegramApprovalAdapter::new(tg).ok());
        Self {
            saif_bot_home,
            config,
            web_config,
            store,
            broker,
            events_tx,
            push_client,
            telegram_adapter,
            runtime: Arc::new(RuntimeRegistry::new()),
        }
    }

    pub fn with_adapter_factory(self, factory: Arc<dyn AdapterFactory>) -> Self {
        self.runtime.set_adapter_factory(factory);
        self
    }

    pub fn with_mesh_credentials(self, creds: MeshRuntimeCreds) -> Self {
        self.runtime.set_mesh_credentials(creds);
        self
    }
}

#[derive(Debug, Deserialize)]
pub struct TokenQuery {
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResolvePayload {
    decision: ApprovalDecision,
}

#[derive(Debug, Deserialize)]
struct SwapPayload {
    target_profile_id: String,
}

#[derive(Debug, Deserialize)]
struct AnnotatePayload {
    file_path: String,
    hunk_header: String,
    old_line: Option<u32>,
    new_line: Option<u32>,
    side: Option<String>,
    comment: String,
}

#[derive(Debug, Deserialize)]
struct PushSubscribePayload {
    endpoint: String,
    p256dh: String,
    auth_secret: String,
    device_label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MoveRequestPayload {
    target_node_id: String,
    #[serde(default)]
    remote_repo: Option<String>,
    #[serde(default)]
    target_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateThreadPayload {
    repo_root: String,
    title: String,
    harness: HarnessKind,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SendTurnPayload {
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    annotations: Vec<DiffAnnotationPayload>,
    #[serde(default)]
    include_draft_annotations: bool,
}

#[derive(Debug, Deserialize)]
struct ThreadGitActionPayload {
    action: GitActionKind,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PtyStartPayload {
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
}

/// Build the Axum router serving PWA assets, REST APIs, `/ws`, Web Push, and Telegram webhooks.
pub fn build_router(state: WebState) -> Router {
    Router::new()
        .route("/", get(get_index))
        .route("/manifest.webmanifest", get(get_manifest))
        .route("/sw.js", get(get_sw))
        .route("/assets/saif_bot_pwa.wasm", get(get_wasm))
        .route("/healthz", get(get_healthz))
        .route("/ws", get(ws_upgrade))
        .route("/api/status", get(api_status))
        .route("/api/threads", get(api_threads).post(api_create_thread))
        .route(
            "/api/threads/{id}/turns",
            get(api_thread_turns).post(api_send_turn),
        )
        .route("/api/threads/{id}/cancel", post(api_cancel_turn))
        .route("/api/threads/{id}/git", post(api_thread_git_action))
        .route("/api/threads/{id}/pty/start", post(api_pty_start))
        .route("/api/threads/{id}/pty/snapshot", get(api_pty_snapshot))
        .route("/api/threads/{id}/diff", get(api_thread_diff))
        .route(
            "/api/threads/{id}/annotations",
            get(api_list_annotations).post(api_add_annotation),
        )
        .route("/api/threads/{id}/swap", post(api_swap_profile))
        .route("/api/threads/{id}/move", post(api_request_thread_move))
        .route("/api/profiles", get(api_profiles))
        .route("/api/mesh/nodes", get(api_mesh_nodes))
        .route("/api/approvals", get(api_list_approvals))
        .route("/api/approvals/{id}/resolve", post(api_resolve_approval))
        .route("/api/push/vapid-key", get(api_vapid_key))
        .route("/api/push/subscribe", post(api_push_subscribe))
        .route("/api/telegram/webhook", post(api_telegram_webhook))
        .with_state(state)
}

/// Bind and serve `saif-bot-web` cleanly, refusing non-loopback binds unless opted in.
pub async fn serve(
    web_cfg: &WebConfig,
    state: WebState,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<SocketAddr, WebError> {
    let addr: SocketAddr =
        web_cfg
            .bind_addr
            .parse()
            .map_err(|source| WebError::InvalidBindAddr {
                addr: web_cfg.bind_addr.clone(),
                source,
            })?;
    if !addr.ip().is_loopback() && !web_cfg.allow_non_loopback {
        return Err(WebError::NonLoopbackBindRefused(web_cfg.bind_addr.clone()));
    }

    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_router(state);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        })
        .await?;

    Ok(local_addr)
}

fn is_authorized(state: &WebState, headers: &HeaderMap, query: Option<&TokenQuery>) -> bool {
    if state.web_config.trust_tailscale_header {
        if let Some(ts_user) = headers
            .get("tailscale-user-login")
            .and_then(|v| v.to_str().ok())
        {
            if !ts_user.trim().is_empty() {
                return true;
            }
        }
    }

    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            raw.strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
        })
        .map(str::trim);

    let candidate = bearer.or_else(|| query.and_then(|q| q.token.as_deref()).map(str::trim));
    match candidate {
        Some(tok) => constant_time_str_eq(tok, &state.web_config.auth_token),
        None => false,
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = digest(&SHA256, a.as_bytes());
    let db = digest(&SHA256, b.as_bytes());
    let mut diff: u8 = 0;
    for (x, y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

async fn get_index() -> impl IntoResponse {
    (
        [
            (header::CONTENT_SECURITY_POLICY, DASHBOARD_CSP),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(INDEX_HTML),
    )
}

async fn get_manifest() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/manifest+json")],
        MANIFEST_JSON,
    )
}

async fn get_sw() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/javascript")],
        SERVICE_WORKER_JS,
    )
}

async fn get_wasm() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/wasm"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        PWA_WASM_BYTES,
    )
}

async fn get_healthz() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "saif-bot-web" }))
}

async fn api_status(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let threads = {
        let g = state.store.lock().expect("vault mutex");
        g.list_threads().unwrap_or_default()
    };
    let summaries: Vec<_> = threads.iter().map(|t| t.to_summary()).collect();
    let mem = read_host_memory().ok();
    let (def_cfg, def_mcp) = default_mcp_paths();
    let mcp = run_mcp_audit_optional(
        &def_cfg,
        &def_mcp,
        state.config.guard.mcp_warn_mb,
        state.config.guard.mcp_warn_procs,
    )
    .ok();
    let agy_decision = match (&mem, &mcp) {
        (Some(m), Some(rep)) => Some(SaifGuard::evaluate(
            HarnessKind::Agy,
            m,
            rep,
            &[],
            &state.config.guard,
        )),
        _ => None,
    };

    Json(json!({
        "threads": summaries,
        "memory": mem,
        "mcp_summary": mcp.map(|r| r.summary),
        "agy_admission": agy_decision,
    }))
    .into_response()
}

async fn api_threads(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let g = state.store.lock().expect("vault mutex");
    match g.list_threads() {
        Ok(list) => Json(list).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_create_thread(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(body): Json<CreateThreadPayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match create_managed_thread(
        &state,
        &body.repo_root,
        &body.title,
        body.harness,
        body.profile_id.as_deref(),
        body.node_id.as_deref(),
    )
    .await
    {
        Ok(thread) => (StatusCode::CREATED, Json(thread)).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_thread_turns(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let g = state.store.lock().expect("vault mutex");
    match g.get_thread(&id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "thread not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }
    match (
        g.list_turns_for_thread(&id),
        g.list_turn_events_for_thread(&id),
    ) {
        (Ok(turns), Ok(events)) => {
            Json(json!({ "turns": turns, "events": events })).into_response()
        }
        (Err(e), _) | (_, Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_send_turn(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<SendTurnPayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match start_thread_turn(
        &state,
        &id,
        &body.prompt,
        body.annotations,
        body.include_draft_annotations,
    )
    .await
    {
        Ok(seq) => (
            StatusCode::ACCEPTED,
            Json(json!({ "accepted": true, "thread_id": id, "seq": seq })),
        )
            .into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_cancel_turn(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let cancelled = cancel_thread_turn(&state, &id);
    Json(json!({ "thread_id": id, "cancelled": cancelled })).into_response()
}

async fn api_thread_git_action(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ThreadGitActionPayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match execute_git_action_request(
        &state,
        &id,
        body.action,
        body.message,
        body.remote,
        body.title,
        body.body,
    )
    .await
    {
        Ok((code, val)) => (code, Json(val)).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_pty_start(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    body_opt: Option<Json<PtyStartPayload>>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let payload = body_opt.map(|j| j.0);
    let (cols, rows, program, args) = match payload {
        Some(p) => (p.cols, p.rows, p.program, p.args),
        None => (None, None, None, None),
    };
    match ensure_thread_pty(&state, &id, cols, rows, program, args) {
        Ok(snap) => Json(snap).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_pty_snapshot(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match pty_snapshot_for_thread(&state, &id) {
        Some(snap) => Json(snap).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("no active PTY for thread '{id}'") })),
        )
            .into_response(),
    }
}

async fn api_profiles(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let g = state.store.lock().expect("vault mutex");
    match g.list_profiles() {
        Ok(list) => Json(list).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_mesh_nodes(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let g = state.store.lock().expect("vault mutex");
    match g.list_nodes() {
        Ok(nodes) => Json(nodes).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_request_thread_move(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<MoveRequestPayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match request_thread_move(
        &state,
        &id,
        &body.target_node_id,
        body.remote_repo.as_deref(),
        body.target_addr.as_deref(),
    ) {
        Ok(rec) => (StatusCode::ACCEPTED, Json(rec)).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

fn request_thread_move(
    state: &WebState,
    thread_id: &str,
    target_node_id: &str,
    remote_repo: Option<&str>,
    target_addr: Option<&str>,
) -> Result<saif_bot_vault::ApprovalRequestRecord, (StatusCode, String)> {
    let clean_target = target_node_id.trim();
    if clean_target.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "target_node_id must not be empty".to_string(),
        ));
    }
    let thread = {
        let g = state.store.lock().expect("vault mutex");
        g.get_thread(thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    format!("thread '{thread_id}' not found"),
                )
            })?
    };
    if let Some(existing) = &thread.migrated_to_node {
        return Err((
            StatusCode::CONFLICT,
            format!("thread '{thread_id}' is already migrated to node '{existing}'"),
        ));
    }
    let summary = format!(
        "Move thread {} ({}) -> node {}",
        thread.thread_id, thread.owner_node_id, clean_target
    );
    let payload = json!({
        "from_node_id": thread.owner_node_id,
        "target_node_id": clean_target,
        "remote_repo": remote_repo,
        "target_addr": target_addr,
    })
    .to_string();
    let (rec, rx) = state
        .broker
        .request_approval(thread_id, ApprovalKind::MoveThread, &summary, &payload, 600)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    spawn_post_approval_executor(state.clone(), rec.clone(), rx);
    dispatch_outbound_notifications(
        state.clone(),
        "Approval Required: Move Thread".to_string(),
        rec.summary.clone(),
        thread_id.to_string(),
        Some(rec.clone()),
    );
    Ok(rec)
}

async fn api_thread_diff(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let thread = {
        let g = state.store.lock().expect("vault mutex");
        g.get_thread(&id)
    };
    let Ok(Some(t)) = thread else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "thread not found" })),
        )
            .into_response();
    };
    match collect_worktree_diff(Path::new(&t.worktree_path)) {
        Ok((raw, parsed)) => Json(json!({ "thread_id": t.thread_id, "branch": t.branch_name, "raw": raw, "diff": parsed })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_list_annotations(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let g = state.store.lock().expect("vault mutex");
    match g.list_diff_annotations(&id, None) {
        Ok(list) => Json(list).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_add_annotation(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AnnotatePayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let branch_name = {
        let g = state.store.lock().expect("vault mutex");
        match g.get_thread(&id) {
            Ok(Some(t)) => t.branch_name,
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "thread not found" })),
                )
                    .into_response()
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response()
            }
        }
    };

    let ann = DiffAnnotationRecord {
        annotation_id: format!("ann-{}", &Uuid::new_v4().to_string()[..12]),
        thread_id: id.clone(),
        file_path: body.file_path,
        hunk_header: body.hunk_header,
        old_line: body.old_line,
        new_line: body.new_line,
        line_side: body.side.unwrap_or_else(|| "add".to_string()),
        comment: body.comment,
        dispatched_turn_id: None,
        status: "draft".to_string(),
        created_at: Utc::now().timestamp(),
    };
    {
        let g = state.store.lock().expect("vault mutex");
        if let Err(e) = g.add_diff_annotation(&ann) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }
    let xml = format_diff_review_prompt(
        &id,
        &branch_name,
        &[DiffAnnotationPayload {
            file_path: ann.file_path.clone(),
            hunk_header: ann.hunk_header.clone(),
            old_line: ann.old_line,
            new_line: ann.new_line,
            comment: ann.comment.clone(),
        }],
    );
    (
        StatusCode::CREATED,
        Json(json!({ "annotation": ann, "preview_xml": xml })),
    )
        .into_response()
}

async fn api_swap_profile(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<SwapPayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match perform_profile_swap(&state, &id, &body.target_profile_id) {
        Ok(ev) => Json(ev).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

fn perform_profile_swap(
    state: &WebState,
    thread_id: &str,
    target_profile_id: &str,
) -> Result<WsServerEvent, (StatusCode, String)> {
    let _ = cancel_thread_turn(state, thread_id);
    let now = Utc::now().timestamp();
    let ev = {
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
        let target = g
            .get_profile(target_profile_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    format!("profile '{target_profile_id}' not found"),
                )
            })?;

        if !target.state.is_routable() {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "target profile '{}' is in state '{}'",
                    target.profile_id, target.state
                ),
            ));
        }
        let from_profile = thread
            .active_profile_id
            .unwrap_or_else(|| "none".to_string());
        g.update_thread_harness_and_profile(
            thread_id,
            target.harness,
            &target.profile_id,
            None,
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        WsServerEvent::FallbackHandoff {
            thread_id: thread_id.to_string(),
            from_profile,
            to_profile: target.profile_id,
            reason: "manual_hot_swap".to_string(),
            cooldown_until: None,
        }
    };
    let _ = state.events_tx.send(ev.clone());
    broadcast_inbox_snapshot(state);
    Ok(ev)
}

async fn api_list_approvals(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match state.broker.list_pending() {
        Ok(list) => Json(list).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_resolve_approval(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ResolvePayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    match state.broker.resolve_approval(&id, body.decision, "pwa") {
        Ok(rec) => Json(rec).into_response(),
        Err(ApprovalError::NotFound(_)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "approval not found" })),
        )
            .into_response(),
        Err(ApprovalError::AlreadyResolved { status, .. }) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": format!("already resolved: {status}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_vapid_key(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let pk = state
        .web_config
        .vapid_keys
        .as_ref()
        .map(|k| k.public_key_b64url.clone());
    Json(json!({ "public_key": pk })).into_response()
}

async fn api_push_subscribe(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(body): Json<PushSubscribePayload>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let sub = PushSubscriptionRecord {
        sub_id: format!("sub-{}", &Uuid::new_v4().to_string()[..12]),
        endpoint: body.endpoint,
        p256dh: body.p256dh,
        auth_secret: body.auth_secret,
        device_label: body
            .device_label
            .unwrap_or_else(|| "pwa-device".to_string()),
        created_at: Utc::now().timestamp(),
        last_sent_at: None,
    };
    let g = state.store.lock().expect("vault mutex");
    match g.upsert_push_subscription(&sub) {
        Ok(()) => (StatusCode::CREATED, Json(sub)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_telegram_webhook(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(update): Json<Value>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    let Some(adapter) = &state.telegram_adapter else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "telegram adapter not configured" })),
        )
            .into_response();
    };
    match adapter
        .handle_update(&update, &state.broker, &state.store)
        .await
    {
        Ok(msg) => Json(json!({ "ok": true, "result": msg })).into_response(),
        Err(crate::telegram::TelegramError::UnauthorizedChat(_)) => unauthorized(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if !is_authorized(&state, &headers, Some(&q)) {
        return unauthorized();
    }
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(socket: WebSocket, state: WebState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.events_tx.subscribe();

    let initial_threads: Vec<_> = {
        let g = state.store.lock().expect("vault mutex");
        g.list_threads()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.to_summary())
            .collect()
    };
    let init_ev = WsServerEvent::InboxSnapshot {
        threads: initial_threads,
    };
    if let Ok(txt) = serde_json::to_string(&init_ev) {
        if sender.send(Message::Text(txt.into())).await.is_err() {
            return;
        }
    }

    let pending_approvals = state.broker.list_pending().unwrap_or_default();
    for a in pending_approvals {
        let ev = WsServerEvent::ApprovalRequired {
            approval_id: a.approval_id,
            thread_id: a.thread_id,
            kind: a.kind,
            summary: a.summary,
            expires_at: a.expires_at,
        };
        if let Ok(txt) = serde_json::to_string(&ev) {
            let _ = sender.send(Message::Text(txt.into())).await;
        }
    }

    for pty_ev in list_alive_pty_snapshots(&state) {
        if let Ok(txt) = serde_json::to_string(&pty_ev) {
            let _ = sender.send(Message::Text(txt.into())).await;
        }
    }

    loop {
        tokio::select! {
            ev_res = rx.recv() => {
                match ev_res {
                    Ok(ev) => {
                        if let Ok(txt) = serde_json::to_string(&ev) {
                            if sender.send(Message::Text(txt.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            msg_opt = receiver.next() => {
                match msg_opt {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(frame) = serde_json::from_str::<WsClientFrame>(&txt) {
                            handle_client_frame(&state, frame).await;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn execute_git_action_request(
    state: &WebState,
    thread_id: &str,
    action: GitActionKind,
    message: Option<String>,
    remote: Option<String>,
    title: Option<String>,
    body: Option<String>,
) -> Result<(StatusCode, Value), (StatusCode, String)> {
    let thread = {
        let g = state.store.lock().expect("vault mutex");
        g.get_thread(thread_id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    format!("thread '{thread_id}' not found"),
                )
            })?
    };

    match action {
        GitActionKind::Commit => {
            let msg = message
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "chore: worktree checkpoint".to_string());
            let wt = thread.worktree_path.clone();
            let sha = tokio::task::spawn_blocking(move || {
                stage_and_commit(
                    Path::new(&wt),
                    None,
                    &msg,
                    Some("Ridlo Abelian"),
                    Some("ridlofalaky@gmail.com"),
                )
            })
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    redact_sensitive_text(&e.to_string()),
                )
            })?;
            broadcast_inbox_snapshot(state);
            Ok((StatusCode::OK, json!({ "committed": true, "sha": sha })))
        }
        GitActionKind::Push => {
            let remote_name = remote
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "origin".to_string());
            let (rec, rx) = state
                .broker
                .request_approval(
                    thread_id,
                    ApprovalKind::GitPush,
                    &format!("Push branch {} to {remote_name}", thread.branch_name),
                    &json!({ "branch": thread.branch_name, "remote": remote_name }).to_string(),
                    600,
                )
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            spawn_post_approval_executor(state.clone(), rec.clone(), rx);
            dispatch_outbound_notifications(
                state.clone(),
                "Approval Required: Git Push".to_string(),
                rec.summary.clone(),
                thread_id.to_string(),
                Some(rec.clone()),
            );
            Ok((StatusCode::ACCEPTED, json!(rec)))
        }
        GitActionKind::Pr => {
            let pr_title = title
                .or(message)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{}: {}", thread.title, thread.branch_name));
            let (rec, rx) = state
                .broker
                .request_approval(
                    thread_id,
                    ApprovalKind::PrCreate,
                    &format!("Create PR from branch {}: {pr_title}", thread.branch_name),
                    &json!({
                        "branch": thread.branch_name,
                        "title": pr_title,
                        "body": body.unwrap_or_default(),
                    })
                    .to_string(),
                    600,
                )
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            spawn_post_approval_executor(state.clone(), rec.clone(), rx);
            dispatch_outbound_notifications(
                state.clone(),
                "Approval Required: Pull Request".to_string(),
                rec.summary.clone(),
                thread_id.to_string(),
                Some(rec.clone()),
            );
            Ok((StatusCode::ACCEPTED, json!(rec)))
        }
    }
}

async fn handle_client_frame(state: &WebState, frame: WsClientFrame) {
    match frame {
        WsClientFrame::ThreadCreate {
            repo_root,
            title,
            harness,
            profile_id,
        } => {
            let _ = create_managed_thread(
                state,
                &repo_root,
                &title,
                harness,
                profile_id.as_deref(),
                None,
            )
            .await;
        }
        WsClientFrame::TurnSend {
            thread_id,
            prompt,
            annotations,
        } => {
            let _ = start_thread_turn(state, &thread_id, &prompt, annotations, false).await;
        }
        WsClientFrame::TurnCancel { thread_id } => {
            let _ = cancel_thread_turn(state, &thread_id);
        }
        WsClientFrame::PtyInput {
            thread_id,
            bytes_b64,
        } => {
            let _ = handle_pty_input(state, &thread_id, &bytes_b64);
        }
        WsClientFrame::PtyResize {
            thread_id,
            cols,
            rows,
        } => {
            let _ = handle_pty_resize(state, &thread_id, cols, rows);
        }
        WsClientFrame::ProfileSwap {
            thread_id,
            target_profile_id,
        } => {
            let _ = perform_profile_swap(state, &thread_id, &target_profile_id);
        }
        WsClientFrame::ApprovalResolve {
            approval_id,
            decision,
        } => {
            let _ = state.broker.resolve_approval(&approval_id, decision, "pwa");
        }
        WsClientFrame::ThreadMove {
            thread_id,
            target_node_id,
        } => {
            let _ = request_thread_move(state, &thread_id, &target_node_id, None, None);
        }
        WsClientFrame::GitAction {
            thread_id,
            action,
            message,
        } => {
            let _ =
                execute_git_action_request(state, &thread_id, action, message, None, None, None)
                    .await;
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use saif_bot_vault::VaultStore;
    use tempfile::TempDir;

    #[tokio::test]
    async fn refuses_non_loopback_by_default_and_serves_authenticated_pwa_routes() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap()));
        let bad_cfg = WebConfig {
            bind_addr: "0.0.0.0:7421".into(),
            allow_non_loopback: false,
            ..Default::default()
        };
        let state = WebState::new(
            tmp.path().to_path_buf(),
            SaifBotConfig::default(),
            bad_cfg.clone(),
            Arc::clone(&store),
        );
        let cancel = tokio_util::sync::CancellationToken::new();
        let err = serve(&bad_cfg, state, cancel).await.unwrap_err();
        assert!(matches!(err, WebError::NonLoopbackBindRefused(_)));

        // Verify constant-time auth & embedded WASM bytes
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = WebConfig {
            bind_addr: addr.to_string(),
            auth_token: "test-tok-123".into(),
            trust_tailscale_header: true,
            ..Default::default()
        };
        let st = WebState::new(
            tmp.path().to_path_buf(),
            SaifBotConfig::default(),
            cfg,
            store,
        );
        let app = build_router(st);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let unauth = client
            .get(format!("http://{addr}/api/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let ts_auth = client
            .get(format!("http://{addr}/api/status"))
            .header("Tailscale-User-Login", "ridlo@tailnet")
            .send()
            .await
            .unwrap();
        assert_eq!(ts_auth.status(), StatusCode::OK);

        let wasm_resp = client
            .get(format!("http://{addr}/assets/saif_bot_pwa.wasm"))
            .send()
            .await
            .unwrap();
        assert_eq!(wasm_resp.status(), StatusCode::OK);
        let wasm_bytes = wasm_resp.bytes().await.unwrap();
        assert!(wasm_bytes.starts_with(b"\0asm"));

        let _unused = Request::builder().uri("/").body(Body::empty()).unwrap();
        task.abort();
    }
}
