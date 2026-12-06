use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use crossterm::event::KeyCode;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use ring::agreement::{EphemeralPrivateKey, ECDH_P256};
use ring::rand::SystemRandom;
use saif_bot_core::rpc::TurnDeltaKind;
use saif_bot_core::{
    AccountState, GitActionKind, HarnessKind, InboxState, LoginProfileRecord, NodeSnapshot,
    NodeStatus, SaifBotConfig, ThreadMode, ThreadSummary, WsClientFrame, WsServerEvent,
};
use saif_bot_git::WorktreeManager;
use saif_bot_mesh::{
    generate_cluster_secret, spawn_mesh_server, DelegateTaskRequest, MeshClient, MeshServerConfig,
    MeshState, NodeIdentityKey,
};
use saif_bot_pwa::PwaUiState;
use saif_bot_runtime::{
    AdapterError, AdapterEvent, AdapterFactory, HarnessAdapter, HostMemorySnapshot, TurnOutput,
    TurnRequest,
};
use saif_bot_tui::{TuiAction, TuiApp};
use saif_bot_vault::{NewThreadRecord, PushSubscriptionRecord, SecretScope, VaultStore};
use saif_bot_web::{
    build_router, MeshRuntimeCreds, TelegramConfig, VapidKeys, WebConfig, WebState, INDEX_HTML,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_util::sync::CancellationToken;

fn init_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    assert!(Command::new("git")
        .args(["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(dir.join("lib.rs"), "pub fn v() -> u8 { 1 }\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "add", "lib.rs"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            dir.to_str().unwrap(),
            "-c",
            "user.name=Ridlo Abelian",
            "-c",
            "user.email=ridlofalaky@gmail.com",
            "commit",
            "-m",
            "init",
        ])
        .output()
        .unwrap()
        .status
        .success());
    let rev = Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8(rev.stdout).unwrap().trim().to_string()
}

fn mock_mem(total_mb: u64, avail_mb: u64) -> HostMemorySnapshot {
    HostMemorySnapshot {
        total_kb: total_mb * 1024,
        free_kb: avail_mb * 512,
        available_kb: avail_mb * 1024,
        swap_total_kb: 2048 * 1024,
        swap_free_kb: 2048 * 1024,
    }
}

struct Wave6MockFactory;

#[async_trait]
impl AdapterFactory for Wave6MockFactory {
    fn build(
        &self,
        profile: &LoginProfileRecord,
        _saif_bot_home: &Path,
        _scope: &SecretScope,
    ) -> Result<Box<dyn HarnessAdapter>, AdapterError> {
        Ok(Box::new(Wave6MockAdapter {
            harness: profile.harness,
            profile_id: profile.profile_id.clone(),
        }))
    }
}

struct Wave6MockAdapter {
    harness: HarnessKind,
    profile_id: String,
}

#[async_trait]
impl HarnessAdapter for Wave6MockAdapter {
    fn harness_kind(&self) -> HarnessKind {
        self.harness
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        if self.profile_id == "agy-01" {
            let _ = events.send(AdapterEvent::ToolComplete {
                name: "inspect_repo".into(),
                output_preview: "ok".into(),
                ok: true,
            });
            let _ = events.send(AdapterEvent::TextDelta("partial-from-agy ".into()));
            return Err(AdapterError::RateLimited {
                retry_after_secs: Some(300),
                detail: "HTTP 429 from agy-01".into(),
            });
        }
        if req.prompt.contains("cancel-me") {
            let _ = events.send(AdapterEvent::TextDelta("waiting-cancel".into()));
            cancel.cancelled().await;
            return Err(AdapterError::Cancelled);
        }
        assert!(req.prompt.contains("mid-turn fallback continuation"));
        assert!(req.prompt.contains("inspect_repo: ok"));
        assert!(req.prompt.contains("<diff_review"));
        assert!(req.prompt.contains("Avoid hardcoded magic"));
        let _ = events.send(AdapterEvent::TextDelta("claude-completed".into()));
        Ok(TurnOutput {
            external_session_id: "claude-w6-1".into(),
            stop_reason: "end_turn".into(),
            final_text: "claude-completed".into(),
            tool_summaries: vec![],
        })
    }
}

#[tokio::test]
async fn web_live_thread_create_turn_send_streaming_fallback_and_cancel_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let store = Arc::new(Mutex::new(
        VaultStore::open(&home.join("state.db")).unwrap(),
    ));
    {
        let g = store.lock().unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "local".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.ts.net".into(),
            tailscale_ip: "127.0.0.1".into(),
            os: "linux".into(),
            total_ram_mb: 16_384,
            avail_ram_mb: 12_000,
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
            g.upsert_profile(&LoginProfileRecord {
                profile_id: id.into(),
                harness,
                label: id.into(),
                node_id: "local".into(),
                capsule_dir: home
                    .join("capsules")
                    .join(id)
                    .to_string_lossy()
                    .into_owned(),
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
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let web_cfg = WebConfig {
        bind_addr: addr.to_string(),
        auth_token: "w6-live-tok".into(),
        memory_override_for_tests: Some(mock_mem(16_384, 12_000)),
        ..Default::default()
    };
    let state = WebState::new(
        home.clone(),
        SaifBotConfig::default(),
        web_cfg,
        Arc::clone(&store),
    )
    .with_adapter_factory(Arc::new(Wave6MockFactory));

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let mut ws_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("Authorization", "Bearer w6-live-tok".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let _init_snap = ws.next().await.unwrap().unwrap();

    let http = reqwest::Client::new();
    let create_resp = http
        .post(format!("http://{addr}/api/threads"))
        .bearer_auth("w6-live-tok")
        .json(&json!({
            "repo_root": repo,
            "title": "Wave 6 Live",
            "harness": "agy"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let tid = created["thread_id"].as_str().unwrap().to_string();
    assert_eq!(created["active_profile_id"], "agy-01");

    // Draft diff annotation
    let ann_resp = http
        .post(format!("http://{addr}/api/threads/{tid}/annotations"))
        .bearer_auth("w6-live-tok")
        .json(&json!({
            "file_path": "lib.rs",
            "hunk_header": "@@ -1 +1 @@",
            "new_line": 1,
            "comment": "Avoid hardcoded magic"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ann_resp.status(), StatusCode::CREATED);

    // Trigger live turn with draft annotations
    let send_resp = http
        .post(format!("http://{addr}/api/threads/{tid}/turns"))
        .bearer_auth("w6-live-tok")
        .json(&json!({
            "prompt": "implement live runtime",
            "include_draft_annotations": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_resp.status(), StatusCode::ACCEPTED);

    let mut saw_partial = false;
    let mut saw_handoff = false;
    let mut saw_completed = false;
    let mut saw_done_snap = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !saw_done_snap {
        let Ok(Some(Ok(WsMsg::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(500), ws.next()).await
        else {
            continue;
        };
        if let Ok(ev) = serde_json::from_str::<WsServerEvent>(&txt) {
            match ev {
                WsServerEvent::TurnDelta {
                    kind: TurnDeltaKind::Text,
                    payload,
                    ..
                } => {
                    if payload.contains("partial-from-agy") {
                        saw_partial = true;
                    }
                    if payload.contains("claude-completed") {
                        saw_completed = true;
                    }
                }
                WsServerEvent::FallbackHandoff {
                    from_profile,
                    to_profile,
                    ..
                } => {
                    if from_profile == "agy-01" && to_profile == "claude-01" {
                        saw_handoff = true;
                    }
                }
                WsServerEvent::InboxSnapshot { threads }
                    if threads
                        .iter()
                        .any(|t| t.thread_id == tid && t.inbox_state == InboxState::Done) =>
                {
                    saw_done_snap = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_partial, "missing partial delta from agy-01");
    assert!(saw_handoff, "missing FallbackHandoff event");
    assert!(saw_completed, "missing completed delta from claude-01");
    assert!(saw_done_snap, "missing InboxSnapshot Done");

    // Verify turns/events API and sent annotation state
    let turns_val: Value = http
        .get(format!("http://{addr}/api/threads/{tid}/turns"))
        .bearer_auth("w6-live-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(turns_val["turns"].as_array().unwrap().len(), 2);
    assert!(!turns_val["events"].as_array().unwrap().is_empty());
    {
        let g = store.lock().unwrap();
        assert!(g
            .list_diff_annotations(&tid, Some("draft"))
            .unwrap()
            .is_empty());
    }

    // Verify TurnCancel on an in-flight turn (claude-01 is active)
    let send_cancel_resp = http
        .post(format!("http://{addr}/api/threads/{tid}/turns"))
        .bearer_auth("w6-live-tok")
        .json(&json!({ "prompt": "cancel-me" }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_cancel_resp.status(), StatusCode::ACCEPTED);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cancel_resp: Value = http
        .post(format!("http://{addr}/api/threads/{tid}/cancel"))
        .bearer_auth("w6-live-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancel_resp["cancelled"], true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let g = store.lock().unwrap();
        let thr = g.get_thread(&tid).unwrap().unwrap();
        assert_eq!(thr.inbox_state, InboxState::Idle);
    }

    srv.abort();
}

#[tokio::test]
async fn web_pty_ws_bridge_and_reconnect_replay_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let repo = tmp.path().join("repo-pty");
    init_git_repo(&repo);

    let store = Arc::new(Mutex::new(
        VaultStore::open(&home.join("state.db")).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let web_cfg = WebConfig {
        bind_addr: addr.to_string(),
        auth_token: "w6-pty-tok".into(),
        memory_override_for_tests: Some(mock_mem(16_384, 12_000)),
        ..Default::default()
    };
    let state = WebState::new(home.clone(), SaifBotConfig::default(), web_cfg, store);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let http = reqwest::Client::new();
    let created: Value = http
        .post(format!("http://{addr}/api/threads"))
        .bearer_auth("w6-pty-tok")
        .json(&json!({
            "repo_root": repo,
            "title": "PTY Bridge",
            "harness": "saif_acp"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tid = created["thread_id"].as_str().unwrap().to_string();

    let mut ws_req1 = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req1
        .headers_mut()
        .insert("Authorization", "Bearer w6-pty-tok".parse().unwrap());
    let (mut ws1, _) = tokio_tungstenite::connect_async(ws_req1).await.unwrap();
    let _ = ws1.next().await; // initial InboxSnapshot

    let pty_start = http
        .post(format!("http://{addr}/api/threads/{tid}/pty/start"))
        .bearer_auth("w6-pty-tok")
        .json(&json!({ "cols": 80, "rows": 24, "program": "/bin/sh", "args": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(pty_start.status(), StatusCode::OK);
    assert!(home.join("run").join(format!("{tid}.sock")).exists());

    // Resize & feed shell command over WebSocket
    let resize_frame = WsClientFrame::PtyResize {
        thread_id: tid.clone(),
        cols: 100,
        rows: 30,
    };
    ws1.send(WsMsg::Text(
        serde_json::to_string(&resize_frame).unwrap().into(),
    ))
    .await
    .unwrap();

    let input_frame = WsClientFrame::PtyInput {
        thread_id: tid.clone(),
        bytes_b64: BASE64.encode(b"echo WAVE6_PTY_OK\n"),
    };
    ws1.send(WsMsg::Text(
        serde_json::to_string(&input_frame).unwrap().into(),
    ))
    .await
    .unwrap();

    let mut saw_chunk = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && !saw_chunk {
        let Ok(Some(Ok(WsMsg::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(300), ws1.next()).await
        else {
            continue;
        };
        if let Ok(WsServerEvent::PtyChunk {
            thread_id,
            bytes_b64,
        }) = serde_json::from_str(&txt)
        {
            if thread_id == tid {
                let raw = BASE64.decode(bytes_b64.as_bytes()).unwrap();
                if String::from_utf8_lossy(&raw).contains("WAVE6_PTY_OK") {
                    saw_chunk = true;
                }
            }
        }
    }
    assert!(saw_chunk, "did not observe WAVE6_PTY_OK PtyChunk over WS");
    drop(ws1);

    // Reconnect a second WS client and verify PtySnapshot replays scrollback
    let mut ws_req2 = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req2
        .headers_mut()
        .insert("Authorization", "Bearer w6-pty-tok".parse().unwrap());
    let (mut ws2, _) = tokio_tungstenite::connect_async(ws_req2).await.unwrap();
    let mut saw_replay_snap = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline2 && !saw_replay_snap {
        let Ok(Some(Ok(WsMsg::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(300), ws2.next()).await
        else {
            continue;
        };
        if let Ok(WsServerEvent::PtySnapshot {
            thread_id,
            cols,
            rows,
            scrollback_b64,
        }) = serde_json::from_str(&txt)
        {
            if thread_id == tid {
                assert_eq!(cols, 100);
                assert_eq!(rows, 30);
                let raw = BASE64.decode(scrollback_b64.as_bytes()).unwrap();
                if String::from_utf8_lossy(&raw).contains("WAVE6_PTY_OK") {
                    saw_replay_snap = true;
                }
            }
        }
    }
    assert!(saw_replay_snap, "missing replayed PtySnapshot on WS2");
    srv.abort();
}

#[tokio::test]
async fn post_approval_git_push_move_thread_and_notifications_e2e() {
    let tmp = TempDir::new().unwrap();
    let home_src = tmp.path().join("home-src");
    let home_dst = tmp.path().join("home-dst");
    let bare_repo = tmp.path().join("remote.git");
    let repo_src = tmp.path().join("repo-src");
    let repo_dst = tmp.path().join("repo-dst");

    // 1. Setup bare origin remote + source & destination clones
    assert!(Command::new("git")
        .args(["init", "--bare", bare_repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    init_git_repo(&repo_src);
    assert!(Command::new("git")
        .args([
            "-C",
            repo_src.to_str().unwrap(),
            "remote",
            "add",
            "origin",
            bare_repo.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            repo_src.to_str().unwrap(),
            "push",
            "-u",
            "origin",
            "HEAD"
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "clone",
            bare_repo.to_str().unwrap(),
            repo_dst.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());

    // 2. Mock Web Push & Mock Telegram servers
    type PushHitLog = Arc<Mutex<Vec<(String, usize)>>>;
    let push_hits: PushHitLog = Arc::new(Mutex::new(Vec::new()));
    let push_hits_srv = Arc::clone(&push_hits);
    let push_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let push_addr = push_listener.local_addr().unwrap();
    let push_app = Router::new()
        .route(
            "/push/sub1",
            post(
                |State(hits): State<PushHitLog>, headers: HeaderMap, body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    hits.lock().unwrap().push((auth, body.len()));
                    StatusCode::CREATED
                },
            ),
        )
        .with_state(push_hits_srv);
    let push_srv = tokio::spawn(async move {
        let _ = axum::serve(push_listener, push_app).await;
    });

    let tg_cards = Arc::new(Mutex::new(Vec::<Value>::new()));
    let tg_cards_srv = Arc::clone(&tg_cards);
    let tg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tg_addr = tg_listener.local_addr().unwrap();
    let tg_app = Router::new()
        .route(
            "/botTEST_TOK/sendMessage",
            post(
                |State(cards): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    cards.lock().unwrap().push(body);
                    Json(json!({ "ok": true, "result": { "message_id": 1 } }))
                },
            ),
        )
        .with_state(tg_cards_srv);
    let tg_srv = tokio::spawn(async move {
        let _ = axum::serve(tg_listener, tg_app).await;
    });

    // 3. Target Mesh Server (node-dst)
    let cluster_secret = generate_cluster_secret().unwrap();
    let (node_key, key_b64) = NodeIdentityKey::generate().unwrap();
    let mut trusted = HashMap::new();
    trusted.insert("saif-group".to_string(), node_key.public_key_b64());
    let store_dst = Arc::new(Mutex::new(
        VaultStore::open(&home_dst.join("state.db")).unwrap(),
    ));
    let cancel_mesh = CancellationToken::new();
    let (addr_dst, handle_dst) = spawn_mesh_server(
        MeshState::new(
            home_dst.clone(),
            SaifBotConfig::default(),
            MeshServerConfig {
                node_id: "node-dst".into(),
                hostname: "gmktec".into(),
                bind_addr: "127.0.0.1:0".into(),
                cluster_secret: cluster_secret.clone(),
                allow_loopback_for_tests: true,
                trusted_node_pubkeys: trusted,
                warm_repos: vec![repo_dst.clone()],
                memory_override_for_tests: Some(mock_mem(32_768, 24_000)),
                ..Default::default()
            },
            Arc::clone(&store_dst),
        ),
        cancel_mesh.clone(),
    )
    .await
    .unwrap();

    // 4. Seed source VaultStore & WebState
    let store_src = Arc::new(Mutex::new(
        VaultStore::open(&home_src.join("state.db")).unwrap(),
    ));
    let lease = WorktreeManager::create_worktree(&home_src, &repo_src, "thr-apr-w6", "Apr W6", &[])
        .unwrap();
    let branch_name = lease.branch_name.clone();
    fs::write(lease.worktree_path.join("feature.rs"), "pub fn w6() {}\n").unwrap();

    {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let rng = SystemRandom::new();
        let ua_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let ua_pub_b64 = URL_SAFE_NO_PAD.encode(ua_priv.compute_public_key().unwrap().as_ref());
        let auth_b64 = URL_SAFE_NO_PAD.encode([9u8; 16]);

        let g = store_src.lock().unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "saif-group".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.ts.net".into(),
            tailscale_ip: "127.0.0.1".into(),
            os: "linux".into(),
            total_ram_mb: 16_384,
            avail_ram_mb: 12_000,
            active_sessions: 0,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        g.create_thread(NewThreadRecord {
            thread_id: "thr-apr-w6",
            title: "Apr W6",
            repo_root: &lease.repo_root.to_string_lossy(),
            worktree_path: &lease.worktree_path.to_string_lossy(),
            branch_name: &lease.branch_name,
            base_commit_sha: &lease.base_commit_sha,
            allocated_port: Some(lease.port_base),
            owner_node_id: "saif-group",
            active_profile_id: None,
            harness: HarnessKind::SaifAcp,
            inbox_state: InboxState::Done,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
        g.upsert_push_subscription(&PushSubscriptionRecord {
            sub_id: "sub-w6".into(),
            endpoint: format!("http://{push_addr}/push/sub1"),
            p256dh: ua_pub_b64,
            auth_secret: auth_b64,
            device_label: "w6-iphone".into(),
            created_at: 100,
            last_sent_at: None,
        })
        .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut tg_cfg = TelegramConfig::new("TEST_TOK".into(), vec![7777]);
    tg_cfg.api_base_url = format!("http://{tg_addr}");
    let web_cfg = WebConfig {
        bind_addr: addr.to_string(),
        auth_token: "w6-apr-tok".into(),
        vapid_keys: Some(VapidKeys::generate("mailto:w6@ridlo.id").unwrap()),
        telegram: Some(tg_cfg),
        ..Default::default()
    };
    let state = WebState::new(
        home_src.clone(),
        SaifBotConfig::default(),
        web_cfg,
        Arc::clone(&store_src),
    )
    .with_mesh_credentials(MeshRuntimeCreds {
        node_id: "saif-group".into(),
        cluster_secret,
        node_key_pkcs8_b64: Some(key_b64),
    });
    let web_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let mut ws_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("Authorization", "Bearer w6-apr-tok".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let _ = ws.next().await;

    let http = reqwest::Client::new();
    let commit_resp = http
        .post(format!("http://{addr}/api/threads/thr-apr-w6/git"))
        .bearer_auth("w6-apr-tok")
        .json(&json!({ "action": "commit", "message": "wave6 push test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(commit_resp.status(), StatusCode::OK);

    // Trigger GitPush approval -> assert Web Push + Telegram card + real git push on approve
    let push_req_resp = http
        .post(format!("http://{addr}/api/threads/thr-apr-w6/git"))
        .bearer_auth("w6-apr-tok")
        .json(&json!({ "action": "push" }))
        .send()
        .await
        .unwrap();
    assert_eq!(push_req_resp.status(), StatusCode::ACCEPTED);
    let push_apr: Value = push_req_resp.json().await.unwrap();
    let push_apr_id = push_apr["approval_id"].as_str().unwrap().to_string();

    // Wait for async push & telegram deliveries
    let notify_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < notify_deadline {
        if !push_hits.lock().unwrap().is_empty() && !tg_cards.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        !push_hits.lock().unwrap().is_empty(),
        "expected encrypted VAPID Web Push delivery"
    );
    assert!(push_hits.lock().unwrap()[0].0.starts_with("vapid t="));
    assert!(
        !tg_cards.lock().unwrap().is_empty(),
        "expected Telegram inline approval card delivery"
    );

    let apr_ok = http
        .post(format!("http://{addr}/api/approvals/{push_apr_id}/resolve"))
        .bearer_auth("w6-apr-tok")
        .json(&json!({ "decision": "approve" }))
        .send()
        .await
        .unwrap();
    assert_eq!(apr_ok.status(), StatusCode::OK);

    let mut push_executed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !push_executed {
        let Ok(Some(Ok(WsMsg::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(300), ws.next()).await
        else {
            continue;
        };
        if let Ok(WsServerEvent::ApprovalResolved {
            approval_id,
            status,
            ..
        }) = serde_json::from_str(&txt)
        {
            if approval_id == push_apr_id && status == "executed" {
                push_executed = true;
            }
        }
    }
    assert!(push_executed, "GitPush post-approval did not execute");

    let ls_remote = Command::new("git")
        .args([
            "ls-remote",
            "--heads",
            bare_repo.to_str().unwrap(),
            &branch_name,
        ])
        .output()
        .unwrap();
    assert!(ls_remote.status.success());
    assert!(
        String::from_utf8_lossy(&ls_remote.stdout).contains(&branch_name),
        "branch was not pushed to bare remote"
    );

    // Now test MoveThread approval + actual Mesh transfer execution
    let move_req_resp = http
        .post(format!("http://{addr}/api/threads/thr-apr-w6/move"))
        .bearer_auth("w6-apr-tok")
        .json(&json!({
            "target_node_id": "node-dst",
            "remote_repo": repo_dst,
            "target_addr": addr_dst.to_string()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(move_req_resp.status(), StatusCode::ACCEPTED);
    let move_apr: Value = move_req_resp.json().await.unwrap();
    let move_apr_id = move_apr["approval_id"].as_str().unwrap().to_string();

    let move_ok = http
        .post(format!("http://{addr}/api/approvals/{move_apr_id}/resolve"))
        .bearer_auth("w6-apr-tok")
        .json(&json!({ "decision": "approve" }))
        .send()
        .await
        .unwrap();
    assert_eq!(move_ok.status(), StatusCode::OK);

    let mut move_executed = false;
    let deadline_m = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline_m && !move_executed {
        let Ok(Some(Ok(WsMsg::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(300), ws.next()).await
        else {
            continue;
        };
        if let Ok(WsServerEvent::ApprovalResolved {
            approval_id,
            status,
            ..
        }) = serde_json::from_str(&txt)
        {
            if approval_id == move_apr_id && status == "executed" {
                move_executed = true;
            }
        }
    }
    assert!(move_executed, "MoveThread post-approval did not execute");

    {
        let gs = store_src.lock().unwrap();
        let src_thr = gs.get_thread("thr-apr-w6").unwrap().unwrap();
        assert_eq!(src_thr.migrated_to_node.as_deref(), Some("node-dst"));
    }
    {
        let gd = store_dst.lock().unwrap();
        let dst_threads = gd.list_threads().unwrap();
        assert_eq!(dst_threads.len(), 1);
        assert_eq!(dst_threads[0].owner_node_id, "node-dst");
    }

    cancel_mesh.cancel();
    let _ = handle_dst.await;
    web_srv.abort();
    push_srv.abort();
    tg_srv.abort();
}

struct Wave6DelegateFactory;

#[async_trait]
impl AdapterFactory for Wave6DelegateFactory {
    fn build(
        &self,
        profile: &LoginProfileRecord,
        _saif_bot_home: &Path,
        _scope: &SecretScope,
    ) -> Result<Box<dyn HarnessAdapter>, AdapterError> {
        Ok(Box::new(Wave6DelegateAdapter {
            harness: profile.harness,
        }))
    }
}

struct Wave6DelegateAdapter {
    harness: HarnessKind,
}

#[async_trait]
impl HarnessAdapter for Wave6DelegateAdapter {
    fn harness_kind(&self) -> HarnessKind {
        self.harness
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        _cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        let _ = events.send(AdapterEvent::TextDelta(format!(
            "delegated-done: {}",
            req.prompt
        )));
        Ok(TurnOutput {
            external_session_id: "saif-del-1".into(),
            stop_reason: "end_turn".into(),
            final_text: "delegated-output".into(),
            tool_summaries: vec![],
        })
    }
}

#[tokio::test]
async fn mesh_delegate_live_turn_execution_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home-del");
    let repo = tmp.path().join("repo-del");
    init_git_repo(&repo);

    let store = Arc::new(Mutex::new(
        VaultStore::open(&home.join("state.db")).unwrap(),
    ));
    {
        let g = store.lock().unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "worker-1".into(),
            hostname: "gmktec".into(),
            magic_dns: "gmktec.ts.net".into(),
            tailscale_ip: "127.0.0.1".into(),
            os: "linux".into(),
            total_ram_mb: 32_768,
            avail_ram_mb: 24_000,
            active_sessions: 0,
            max_sessions: 6,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        g.upsert_profile(&LoginProfileRecord {
            profile_id: "saif-01".into(),
            harness: HarnessKind::SaifAcp,
            label: "Saif Local".into(),
            node_id: "worker-1".into(),
            capsule_dir: home.join("capsules/saif-01").to_string_lossy().into_owned(),
            priority_rank: 1,
            max_concurrent: 2,
            active_leases: 0,
            state: AccountState::Active,
            cooldown_until: None,
            last_error: None,
            updated_at: 100,
        })
        .unwrap();
    }

    let secret = generate_cluster_secret().unwrap();
    let (ev_tx, mut ev_rx) = broadcast::channel(64);
    let cancel = CancellationToken::new();
    let (addr, handle) = spawn_mesh_server(
        MeshState::new(
            home,
            SaifBotConfig::default(),
            MeshServerConfig {
                node_id: "worker-1".into(),
                hostname: "gmktec".into(),
                bind_addr: "127.0.0.1:0".into(),
                cluster_secret: secret.clone(),
                allow_loopback_for_tests: true,
                warm_repos: vec![repo.clone()],
                memory_override_for_tests: Some(mock_mem(32_768, 24_000)),
                ..Default::default()
            },
            Arc::clone(&store),
        )
        .with_adapter_factory(Arc::new(Wave6DelegateFactory))
        .with_events_tx(ev_tx),
        cancel.clone(),
    )
    .await
    .unwrap();

    let client = MeshClient::new("coord", secret, None).unwrap();
    let resp = client
        .delegate_task(
            &addr.to_string(),
            &DelegateTaskRequest {
                parent_thread_id: None,
                title: "Remote Build".into(),
                repo_root: repo.to_string_lossy().into_owned(),
                harness: HarnessKind::SaifAcp,
                profile_id: Some("saif-01".into()),
                prompt: "run diagnostics".into(),
            },
        )
        .await
        .unwrap();

    let mut saw_delta = false;
    let mut saw_done = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && !(saw_delta && saw_done) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(250), ev_rx.recv()).await {
            match ev {
                WsServerEvent::TurnDelta {
                    thread_id, payload, ..
                } if thread_id == resp.thread_id && payload.contains("delegated-done") => {
                    saw_delta = true;
                }
                WsServerEvent::InboxSnapshot { threads }
                    if threads.iter().any(|t| {
                        t.thread_id == resp.thread_id && t.inbox_state == InboxState::Done
                    }) =>
                {
                    saw_done = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_delta, "expected live TurnDelta on mesh events_tx");
    assert!(saw_done, "expected InboxSnapshot Done on mesh events_tx");

    {
        let g = store.lock().unwrap();
        let turns = g.list_turns_for_thread(&resp.thread_id).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].status, "completed");
        assert!(!g
            .list_turn_events_for_thread(&resp.thread_id)
            .unwrap()
            .is_empty());
        assert!(!g
            .search_turns_fts("delegated-output", 5)
            .unwrap()
            .is_empty());
    }

    cancel.cancel();
    let _ = handle.await;
}

#[test]
fn pwa_and_tui_wave6_controls_e2e() {
    assert!(!INDEX_HTML.contains(".innerHTML"));
    assert!(INDEX_HTML.contains("saif_pwa_select_thread"));
    assert!(INDEX_HTML.contains("/api/threads"));
    assert!(INDEX_HTML.contains("/pty/start"));

    let mut pwa = PwaUiState::default();
    pwa.apply_event(WsServerEvent::InboxSnapshot {
        threads: vec![
            ThreadSummary {
                thread_id: "t-a".into(),
                title: "A".into(),
                repo_root: "/r".into(),
                worktree_path: "/w".into(),
                branch_name: "saif/a".into(),
                owner_node_id: "local".into(),
                active_profile_id: None,
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Working,
                mode_preference: ThreadMode::Chat,
                updated_at: 20,
            },
            ThreadSummary {
                thread_id: "t-b".into(),
                title: "B".into(),
                repo_root: "/r".into(),
                worktree_path: "/w".into(),
                branch_name: "saif/b".into(),
                owner_node_id: "local".into(),
                active_profile_id: None,
                harness: HarnessKind::Claude,
                inbox_state: InboxState::Idle,
                mode_preference: ThreadMode::Chat,
                updated_at: 10,
            },
        ],
    });
    pwa.apply_event(WsServerEvent::PtyChunk {
        thread_id: "t-b".into(),
        bytes_b64: BASE64.encode(b"BETA_SHELL\r\n"),
    });
    pwa.select_thread("t-b");
    assert_eq!(pwa.terminal.render_lines()[0], "BETA_SHELL");

    let mut tui = TuiApp::default();
    tui.apply_server_event(WsServerEvent::InboxSnapshot {
        threads: pwa.threads.clone(),
    });
    assert_eq!(tui.handle_key(KeyCode::Char('i')), TuiAction::None);
    for c in "hello".chars() {
        tui.handle_key(KeyCode::Char(c));
    }
    assert_eq!(
        tui.handle_key(KeyCode::Enter),
        TuiAction::SendPrompt {
            thread_id: "t-a".into(),
            prompt: "hello".into(),
        }
    );
    assert_eq!(
        tui.handle_key(KeyCode::Char('p')),
        TuiAction::GitAction {
            thread_id: "t-a".into(),
            action: GitActionKind::Push,
            message: None,
        }
    );
}
