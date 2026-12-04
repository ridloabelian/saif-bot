use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use crossterm::event::KeyCode;
use futures_util::{SinkExt, StreamExt};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use reqwest::StatusCode;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::SystemRandom;
use ring::signature::{UnparsedPublicKey as SigPubKey, ECDSA_P256_SHA256_FIXED};
use saif_bot_core::{
    AccountState, ApprovalDecision, ApprovalKind, HarnessKind, InboxState, LoginProfileRecord,
    NodeSnapshot, NodeStatus, SaifBotConfig, ThreadMode, ThreadSummary, WsClientFrame,
    WsServerEvent,
};
use saif_bot_pwa::PwaUiState;
use saif_bot_tui::TuiApp;
use saif_bot_vault::{NewThreadRecord, PushSubscriptionRecord, VaultStore};
use saif_bot_web::{
    build_router, TelegramApprovalAdapter, TelegramConfig, VapidKeys, VapidPushClient, WebConfig,
    WebState, PWA_WASM_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMsg;

struct Len(usize);
impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn b64url_decode(s: &str) -> Vec<u8> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.decode(s.as_bytes()).unwrap()
}

fn b64url_encode(b: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(b)
}

#[test]
fn wasm_pwa_asset_matches_compiled_artifact_and_replays_events() {
    assert!(PWA_WASM_BYTES.starts_with(b"\0asm"));
    let compiled_wasm = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("saif-bot-pwa")
        .join("target")
        .join("wasm32-unknown-unknown")
        .join("release")
        .join("saif_bot_pwa.wasm");
    if compiled_wasm.is_file() {
        let on_disk = fs::read(&compiled_wasm).unwrap();
        let h_disk = hex::encode(Sha256::digest(&on_disk));
        let h_embedded = hex::encode(Sha256::digest(PWA_WASM_BYTES));
        assert_eq!(
            h_disk, h_embedded,
            "embedded WASM diverges from release build"
        );
    }

    let mut ui = PwaUiState::default();
    let ev = WsServerEvent::ApprovalRequired {
        approval_id: "apr-9".into(),
        thread_id: "thr-9".into(),
        kind: ApprovalKind::GitPush,
        summary: "Push branch saif/demo".into(),
        expires_at: 9_999_999_999,
    };
    ui.apply_event_json(&serde_json::to_string(&ev).unwrap())
        .unwrap();
    assert_eq!(ui.pending_approvals.len(), 1);
    assert!(ui.render_state_json().contains("apr-9"));
}

#[tokio::test]
async fn web_server_auth_ws_approval_broker_hotswap_and_diff_annotations_e2e() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo.join("lib.rs"), "pub fn v() -> u8 { 1 }\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "add", "lib.rs"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            repo.to_str().unwrap(),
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
    fs::write(repo.join("lib.rs"), "pub fn v() -> u8 { 2 }\n").unwrap();

    let store = Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap()));
    {
        let g = store.lock().unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "local".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.tail55b8e3.ts.net".into(),
            tailscale_ip: "100.85.55.67".into(),
            os: "linux".into(),
            total_ram_mb: 7623,
            avail_ram_mb: 5800,
            active_sessions: 0,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        for (id, h, rank) in [
            ("agy-01", HarnessKind::Agy, 1),
            ("claude-01", HarnessKind::Claude, 2),
        ] {
            g.upsert_profile(&LoginProfileRecord {
                profile_id: id.into(),
                harness: h,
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
        g.create_thread(NewThreadRecord {
            thread_id: "thr-web",
            title: "Web E2E",
            repo_root: repo.to_str().unwrap(),
            worktree_path: repo.to_str().unwrap(),
            branch_name: "saif/web",
            base_commit_sha: "abc",
            allocated_port: Some(41000),
            owner_node_id: "local",
            active_profile_id: Some("agy-01"),
            harness: HarnessKind::Agy,
            inbox_state: InboxState::Working,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let web_cfg = WebConfig {
        bind_addr: addr.to_string(),
        auth_token: "secret-e2e-token".into(),
        trust_tailscale_header: true,
        vapid_keys: Some(VapidKeys::generate("mailto:test@ridlo.id").unwrap()),
        ..Default::default()
    };
    let state = WebState::new(
        tmp.path().to_path_buf(),
        SaifBotConfig::default(),
        web_cfg,
        Arc::clone(&store),
    );
    let broker = Arc::clone(&state.broker);
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let client = reqwest::Client::new();
    let index_resp = client.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert!(index_resp.headers().contains_key("content-security-policy"));

    // Connect WebSocket with Bearer token
    let mut ws_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("Authorization", "Bearer secret-e2e-token".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();

    // First message must be InboxSnapshot
    let first_msg = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let snap: WsServerEvent = serde_json::from_str(&first_msg).unwrap();
    assert!(matches!(snap, WsServerEvent::InboxSnapshot { threads } if threads.len() == 1));

    // Request an approval and assert WS receives ApprovalRequired, then resolve over WS
    let (apr, waiter) = broker
        .request_approval("thr-web", ApprovalKind::GitPush, "Push saif/web", "{}", 300)
        .unwrap();
    let second_msg = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ev: WsServerEvent = serde_json::from_str(&second_msg).unwrap();
    assert!(matches!(ev, WsServerEvent::ApprovalRequired { .. }));

    let resolve_frame = WsClientFrame::ApprovalResolve {
        approval_id: apr.approval_id,
        decision: ApprovalDecision::Approve,
    };
    ws.send(WsMsg::Text(
        serde_json::to_string(&resolve_frame).unwrap().into(),
    ))
    .await
    .unwrap();
    assert_eq!(waiter.await.unwrap(), ApprovalDecision::Approve);

    // 1-tap hot-swap over REST
    let swap_resp = client
        .post(format!("http://{addr}/api/threads/thr-web/swap"))
        .header("Authorization", "Bearer secret-e2e-token")
        .json(&json!({ "target_profile_id": "claude-01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(swap_resp.status(), StatusCode::OK);
    let swap_ev: Value = swap_resp.json().await.unwrap();
    assert_eq!(swap_ev["to_profile"], "claude-01");

    // Diff + annotation REST check
    let ann_resp = client
        .post(format!("http://{addr}/api/threads/thr-web/annotations"))
        .header("Authorization", "Bearer secret-e2e-token")
        .json(&json!({
            "file_path": "lib.rs",
            "hunk_header": "@@ -1 +1 @@",
            "new_line": 1,
            "comment": "Return 2 safely"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ann_resp.status(), StatusCode::CREATED);
    let ann_json: Value = ann_resp.json().await.unwrap();
    assert!(ann_json["preview_xml"]
        .as_str()
        .unwrap()
        .contains("Return 2 safely"));

    srv_task.abort();
}

#[tokio::test]
async fn vapid_web_push_rfc8291_and_rfc8292_e2e() {
    let keys = VapidKeys::generate("mailto:push@ridlo.id").unwrap();
    let pub_bytes = b64url_decode(&keys.public_key_b64url);

    let rng = SystemRandom::new();
    let ua_priv = Arc::new(Mutex::new(Some(
        EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap(),
    )));
    let ua_pub_b64 = b64url_encode(
        ua_priv
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref(),
    );
    let auth_secret = [42u8; 16];
    let auth_b64 = b64url_encode(&auth_secret);

    let captured = Arc::new(Mutex::new(None::<(String, Vec<u8>)>));
    let cap_srv = Arc::clone(&captured);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/push/1",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let cap = Arc::clone(&cap_srv);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *cap.lock().unwrap() = Some((auth, body.to_vec()));
                StatusCode::CREATED
            }
        }),
    );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let push_client = VapidPushClient::new(keys).unwrap();
    let sub = PushSubscriptionRecord {
        sub_id: "sub-e2e".into(),
        endpoint: format!("http://{addr}/push/1"),
        p256dh: ua_pub_b64.clone(),
        auth_secret: auth_b64,
        device_label: "iOS".into(),
        created_at: 100,
        last_sent_at: None,
    };
    push_client
        .send_notification(&sub, &json!({"title":"NeedsYou","id":"apr-1"}), 300)
        .await
        .unwrap();

    let (auth_hdr, encrypted) = captured.lock().unwrap().take().unwrap();
    let jwt = auth_hdr
        .strip_prefix("vapid t=")
        .unwrap()
        .split(", k=")
        .next()
        .unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    SigPubKey::new(&ECDSA_P256_SHA256_FIXED, &pub_bytes)
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &b64url_decode(parts[2]),
        )
        .expect("ES256 JWT valid");

    let salt: [u8; 16] = encrypted[0..16].try_into().unwrap();
    let as_pub = &encrypted[21..86];
    let mut ct = encrypted[86..].to_vec();
    let priv_key = ua_priv.lock().unwrap().take().unwrap();
    let shared = agree_ephemeral(priv_key, &UnparsedPublicKey::new(&ECDH_P256, as_pub), |s| {
        s.to_vec()
    })
    .unwrap();
    let prk_key = Salt::new(HKDF_SHA256, &auth_secret).extract(&shared);
    let mut info = Vec::from(&b"WebPush: info\x00"[..]);
    info.extend_from_slice(&b64url_decode(&ua_pub_b64));
    info.extend_from_slice(as_pub);
    let mut ikm = [0u8; 32];
    prk_key
        .expand(&[&info], Len(32))
        .unwrap()
        .fill(&mut ikm)
        .unwrap();
    let prk = Salt::new(HKDF_SHA256, &salt).extract(&ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    prk.expand(&[b"Content-Encoding: aes128gcm\x00"], Len(16))
        .unwrap()
        .fill(&mut cek)
        .unwrap();
    prk.expand(&[b"Content-Encoding: nonce\x00"], Len(12))
        .unwrap()
        .fill(&mut nonce)
        .unwrap();
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).unwrap());
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut ct)
        .unwrap();
    let text = std::str::from_utf8(&plain[..plain.len() - 1]).unwrap();
    assert!(text.contains("NeedsYou"));

    srv.abort();
}

#[tokio::test]
async fn telegram_inline_approval_cards_e2e() {
    let sent_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sent_srv = Arc::clone(&sent_calls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/botTEST_TOK/sendMessage",
            post(move |State(log): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                log.lock().unwrap().push(body);
                Json(json!({ "ok": true, "result": { "message_id": 1 } }))
            }),
        )
        .route(
            "/botTEST_TOK/answerCallbackQuery",
            post(|Json(_): Json<Value>| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .with_state(sent_srv);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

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
        g.create_thread(NewThreadRecord {
            thread_id: "thr-tg",
            title: "TG",
            repo_root: "/r",
            worktree_path: "/w",
            branch_name: "saif/tg",
            base_commit_sha: "abc",
            allocated_port: Some(41000),
            owner_node_id: "local",
            active_profile_id: None,
            harness: HarnessKind::Agy,
            inbox_state: InboxState::NeedsYou,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
    }
    let (tx, _) = tokio::sync::broadcast::channel(16);
    let broker = saif_bot_web::ApprovalBroker::new(Arc::clone(&store), tx);
    let (apr, waiter) = broker
        .request_approval(
            "thr-tg",
            ApprovalKind::GitPush,
            "Push with --token hidden123",
            "{}",
            300,
        )
        .unwrap();

    let mut cfg = TelegramConfig::new("TEST_TOK".into(), vec![999111]);
    cfg.api_base_url = format!("http://{addr}");
    let adapter = TelegramApprovalAdapter::new(cfg).unwrap();

    // Unauthorized chat rejected fail-closed
    assert!(adapter.send_approval_card(12345, &apr).await.is_err());

    // Authorized chat receives card with inline buttons and secret redacted
    adapter.send_approval_card(999111, &apr).await.unwrap();
    {
        let calls = sent_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let txt = calls[0]["text"].as_str().unwrap();
        assert!(!txt.contains("hidden123"));
        assert!(
            calls[0]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
                .as_str()
                .unwrap()
                .starts_with("approve:")
        );
    }

    // Callback query resolves broker as 'telegram'
    adapter
        .handle_update(
            &json!({
                "update_id": 1,
                "callback_query": {
                    "id": "cb-1",
                    "data": format!("approve:{}", apr.approval_id),
                    "message": { "chat": { "id": 999111 } }
                }
            }),
            &broker,
            &store,
        )
        .await
        .unwrap();

    assert_eq!(waiter.await.unwrap(), ApprovalDecision::Approve);
    let resolved = store
        .lock()
        .unwrap()
        .get_approval_request(&apr.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.status, "approved");
    assert_eq!(resolved.resolved_via.as_deref(), Some("telegram"));

    srv.abort();
}

#[test]
fn tui_test_backend_renders_inbox_and_handles_hotkeys() {
    let mut app = TuiApp::default();
    app.apply_server_event(WsServerEvent::InboxSnapshot {
        threads: vec![ThreadSummary {
            thread_id: "t-tui".into(),
            title: "Review PR".into(),
            repo_root: "/r".into(),
            worktree_path: "/w".into(),
            branch_name: "saif/pr".into(),
            owner_node_id: "local".into(),
            active_profile_id: Some("agy-01".into()),
            harness: HarnessKind::Agy,
            inbox_state: InboxState::NeedsYou,
            mode_preference: ThreadMode::Chat,
            updated_at: 100,
        }],
    });
    let backend = TestBackend::new(96, 20);
    let mut term = Terminal::new(backend).unwrap();
    term.draw(|f| app.render(f)).unwrap();
    let rendered = format!("{:?}", term.backend().buffer());
    assert!(rendered.contains("Review PR"));
    assert!(rendered.contains("needs_you"));
    assert_eq!(
        app.handle_key(KeyCode::Char('t')),
        saif_bot_tui::TuiAction::ToggleMode(ThreadMode::Terminal)
    );
}
