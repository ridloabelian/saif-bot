use crate::approval::{ApprovalBroker, ApprovalError};
use crate::assets::{DASHBOARD_CSP, INDEX_HTML, MANIFEST_JSON, PWA_WASM_BYTES, SERVICE_WORKER_JS};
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
    ApprovalDecision, ApprovalKind, DiffAnnotationPayload, GitActionKind, HarnessKind,
    SaifBotConfig, WsClientFrame, WsServerEvent,
};
use saif_bot_git::{collect_worktree_diff, format_diff_review_prompt, stage_and_commit};
use saif_bot_runtime::{read_host_memory, run_mcp_audit_optional, SaifGuard};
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
        }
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
        .route("/api/threads", get(api_threads))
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
    match request_thread_move(&state, &id, &body.target_node_id) {
        Ok(rec) => (StatusCode::ACCEPTED, Json(rec)).into_response(),
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

fn request_thread_move(
    state: &WebState,
    thread_id: &str,
    target_node_id: &str,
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
    })
    .to_string();
    let (rec, _rx) = state
        .broker
        .request_approval(thread_id, ApprovalKind::MoveThread, &summary, &payload, 600)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    let now = Utc::now().timestamp();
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
    g.update_thread_harness_and_profile(thread_id, target.harness, &target.profile_id, None, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let ev = WsServerEvent::FallbackHandoff {
        thread_id: thread_id.to_string(),
        from_profile,
        to_profile: target.profile_id,
        reason: "manual_hot_swap".to_string(),
        cooldown_until: None,
    };
    let _ = state.events_tx.send(ev.clone());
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

async fn handle_client_frame(state: &WebState, frame: WsClientFrame) {
    match frame {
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
            let _ = request_thread_move(state, &thread_id, &target_node_id);
        }
        WsClientFrame::GitAction {
            thread_id,
            action,
            message,
        } => {
            let thread_opt = {
                let g = state.store.lock().expect("vault mutex");
                g.get_thread(&thread_id).ok().flatten()
            };
            let Some(thread) = thread_opt else {
                return;
            };
            match action {
                GitActionKind::Commit => {
                    let msg = message.unwrap_or_else(|| "chore: worktree checkpoint".to_string());
                    let _ = stage_and_commit(
                        Path::new(&thread.worktree_path),
                        None,
                        &msg,
                        Some("Ridlo Abelian"),
                        Some("ridlofalaky@gmail.com"),
                    );
                }
                GitActionKind::Push => {
                    let _ = state.broker.request_approval(
                        &thread_id,
                        ApprovalKind::GitPush,
                        &format!("Push branch {} to origin", thread.branch_name),
                        &json!({ "branch": thread.branch_name }).to_string(),
                        600,
                    );
                }
                GitActionKind::Pr => {
                    let _ = state.broker.request_approval(
                        &thread_id,
                        ApprovalKind::PrCreate,
                        &format!("Create PR from branch {}", thread.branch_name),
                        &json!({ "branch": thread.branch_name, "title": message }).to_string(),
                        600,
                    );
                }
            }
        }
        _ => {}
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
