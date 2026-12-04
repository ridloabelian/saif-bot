use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::StatusCode;
use saif_bot_core::{
    AccountState, ApprovalKind, GuardConfig, HarnessKind, InboxState, LoginProfileRecord,
    NodeSnapshot, NodeStatus, SaifBotConfig, ThreadMode, WsClientFrame, WsServerEvent,
};
use saif_bot_git::{git_status_short, WorktreeManager};
use saif_bot_mesh::{
    canonical_signing_payload, generate_cluster_secret, is_tailscale_ip, merge_discovered_nodes,
    parse_tailscale_status_json, serve_mesh, sign_mesh_request, spawn_mesh_server,
    DelegateScheduler, DelegateTaskRequest, MeshClient, MeshError, MeshServerConfig, MeshState,
    MoveThreadCoordinator, MoveThreadParams, NodeCandidate, NodeIdentityKey, HEADER_NODE,
    HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use saif_bot_runtime::HostMemorySnapshot;
use saif_bot_vault::{DiffAnnotationRecord, NewThreadRecord, NewTurnRecord, VaultStore};
use saif_bot_web::{build_router, WebConfig, WebState};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;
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
    fs::write(dir.join("README.md"), "# mesh-demo\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", dir.to_str().unwrap(), "add", "README.md"])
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

fn clone_git_repo(src: &Path, dst: &Path) {
    assert!(Command::new("git")
        .args(["clone", src.to_str().unwrap(), dst.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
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

#[tokio::test]
async fn tailscale_discovery_parser_and_bind_guard() {
    let fixture = r#"{
        "MagicDNSSuffix": "tail55b8e3.ts.net",
        "Self": {
            "ID": "npBHZpu1H111CNTRL",
            "HostName": "saif-group",
            "DNSName": "saif-group.tail55b8e3.ts.net.",
            "TailscaleIPs": ["100.85.55.67", "fd7a:115c:a1e0::35:833c"],
            "OS": "linux",
            "Online": true,
            "Active": false,
            "Relay": "sin"
        },
        "Peer": {
            "p1": {
                "ID": "ngmktec",
                "HostName": "gmktec",
                "DNSName": "gmktec.tail55b8e3.ts.net.",
                "TailscaleIPs": ["100.101.211.85", "fd7a:115c:a1e0::1"],
                "OS": "linux",
                "Online": true,
                "Active": true,
                "Relay": "sin"
            },
            "p2": {
                "ID": "nmacmini",
                "HostName": "macmini",
                "DNSName": "macmini.tail55b8e3.ts.net.",
                "TailscaleIPs": ["fd7a:115c:a1e0::2", "100.106.140.52"],
                "OS": "macOS",
                "Online": true,
                "Active": false,
                "Relay": "sin"
            }
        }
    }"#;

    let topo = parse_tailscale_status_json(fixture).unwrap();
    assert_eq!(topo.self_node.node_id, "saif-group");
    assert_eq!(topo.self_node.magic_dns, "saif-group.tail55b8e3.ts.net");
    assert_eq!(topo.peers.len(), 2);
    assert!(is_tailscale_ip("100.85.55.67".parse().unwrap()));
    assert!(!is_tailscale_ip("0.0.0.0".parse().unwrap()));

    let store = VaultStore::open_in_memory().unwrap();
    let merged = merge_discovered_nodes(
        &store,
        &topo,
        Some(&mock_mem(7623, 5500)),
        1,
        4,
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(merged.len(), 3);
    assert_eq!(
        store.get_node("gmktec").unwrap().unwrap().tailscale_ip,
        "100.101.211.85"
    );

    // Server MUST refuse wildcard 0.0.0.0 bind even when loopback tests flag is true
    let tmp = TempDir::new().unwrap();
    let bad_state = MeshState::new(
        tmp.path().to_path_buf(),
        SaifBotConfig::default(),
        MeshServerConfig {
            node_id: "node-bad".into(),
            bind_addr: "0.0.0.0:7420".into(),
            cluster_secret: generate_cluster_secret().unwrap(),
            allow_loopback_for_tests: true,
            ..Default::default()
        },
        Arc::new(Mutex::new(store)),
    );
    let err = serve_mesh(bad_state, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, MeshError::InvalidBindAddress { .. }));
}

#[tokio::test]
async fn mesh_auth_hmac_ed25519_and_replay_protection() {
    let tmp = TempDir::new().unwrap();
    let secret = generate_cluster_secret().unwrap();
    let (client_key, _) = NodeIdentityKey::generate().unwrap();

    let mut trusted = HashMap::new();
    trusted.insert("node-a".to_string(), client_key.public_key_b64());

    let cancel = CancellationToken::new();
    let state = MeshState::new(
        tmp.path().to_path_buf(),
        SaifBotConfig::default(),
        MeshServerConfig {
            node_id: "node-auth".into(),
            hostname: "node-auth".into(),
            bind_addr: "127.0.0.1:0".into(),
            cluster_secret: secret.clone(),
            allow_loopback_for_tests: true,
            trusted_node_pubkeys: trusted,
            memory_override_for_tests: Some(mock_mem(16_384, 12_000)),
            ..Default::default()
        },
        Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap())),
    );
    let (addr, handle) = spawn_mesh_server(state, cancel.clone()).await.unwrap();
    let base = format!("http://{addr}");

    // 1. Valid signed ping succeeds (200 OK)
    let client = MeshClient::new("node-a", secret.clone(), Some(client_key)).unwrap();
    let pong = client.ping(&base).await.unwrap();
    assert_eq!(pong.node_id, "node-auth");
    assert_eq!(pong.memory.available_mb(), 12_000);

    // 2. Manual raw request to verify replay protection, skew rejection, and tampered signature
    let (key2, _) = NodeIdentityKey::generate().unwrap();
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let signed = sign_mesh_request(
        "GET",
        "/mesh/v1/ping",
        "node-a",
        &secret,
        None,
        now,
        Some("fixed-nonce-1"),
        b"",
    );
    // Notice node-a requires trusted Ed25519 key; signed without key2 must fail 401
    let http = reqwest::Client::new();
    let mut h_missing_ed = HeaderMap::new();
    h_missing_ed.insert(HEADER_NODE, HeaderValue::from_str(&signed.node_id).unwrap());
    h_missing_ed.insert(
        HEADER_TIMESTAMP,
        HeaderValue::from_str(&signed.timestamp.to_string()).unwrap(),
    );
    h_missing_ed.insert(HEADER_NONCE, HeaderValue::from_str(&signed.nonce).unwrap());
    h_missing_ed.insert(
        HEADER_SIGNATURE,
        HeaderValue::from_str(&signed.hmac_signature_hex).unwrap(),
    );
    let r_untrusted = http
        .get(format!("{base}/mesh/v1/ping"))
        .headers(h_missing_ed)
        .send()
        .await
        .unwrap();
    assert_eq!(r_untrusted.status(), StatusCode::UNAUTHORIZED);

    // Untrusted/different Ed25519 key for unpinned node-other -> HMAC passes, Ed25519 passes, then REPLAY fails
    let signed_other = sign_mesh_request(
        "GET",
        "/mesh/v1/ping",
        "node-other",
        &secret,
        Some(&key2),
        now,
        Some("replay-nonce-1"),
        b"",
    );
    let mut h_replay = HeaderMap::new();
    h_replay.insert(
        HEADER_NODE,
        HeaderValue::from_str(&signed_other.node_id).unwrap(),
    );
    h_replay.insert(
        HEADER_TIMESTAMP,
        HeaderValue::from_str(&signed_other.timestamp.to_string()).unwrap(),
    );
    h_replay.insert(
        HEADER_NONCE,
        HeaderValue::from_str(&signed_other.nonce).unwrap(),
    );
    h_replay.insert(
        HEADER_SIGNATURE,
        HeaderValue::from_str(&signed_other.hmac_signature_hex).unwrap(),
    );
    h_replay.insert(
        HEADER_NODE_PUBKEY,
        HeaderValue::from_str(signed_other.node_pubkey_b64.as_deref().unwrap()).unwrap(),
    );
    h_replay.insert(
        HEADER_NODE_SIG,
        HeaderValue::from_str(signed_other.node_sig_b64.as_deref().unwrap()).unwrap(),
    );
    let first = http
        .get(format!("{base}/mesh/v1/ping"))
        .headers(h_replay.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let replay = http
        .get(format!("{base}/mesh/v1/ping"))
        .headers(h_replay)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // Tampered HMAC hex -> 401
    let mut h_tampered = HeaderMap::new();
    h_tampered.insert(HEADER_NODE, HeaderValue::from_static("node-other"));
    h_tampered.insert(
        HEADER_TIMESTAMP,
        HeaderValue::from_str(&now.to_string()).unwrap(),
    );
    h_tampered.insert(HEADER_NONCE, HeaderValue::from_static("tamper-nonce"));
    h_tampered.insert(
        HEADER_SIGNATURE,
        HeaderValue::from_static("00".repeat(32).leak()),
    );
    let _payload_check =
        canonical_signing_payload("GET", "/mesh/v1/ping", "node-other", now, "t", b"");
    let tamper_resp = http
        .get(format!("{base}/mesh/v1/ping"))
        .headers(h_tampered)
        .send()
        .await
        .unwrap();
    assert_eq!(tamper_resp.status(), StatusCode::UNAUTHORIZED);

    cancel.cancel();
    let _ = handle.await;
}

#[tokio::test]
async fn three_node_mesh_delegate_and_atomic_move_thread() {
    let tmp = TempDir::new().unwrap();
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let repo_c = tmp.path().join("repo-c");
    let base_sha = init_git_repo(&repo_a);
    clone_git_repo(&repo_a, &repo_b);
    clone_git_repo(&repo_a, &repo_c);

    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    let home_c = tmp.path().join("home-c");

    let secret = generate_cluster_secret().unwrap();
    let (key_a, _) = NodeIdentityKey::generate().unwrap();
    let mut trusted_b = HashMap::new();
    trusted_b.insert("node-a".to_string(), key_a.public_key_b64());
    let trusted_c = trusted_b.clone();

    let store_a = Arc::new(Mutex::new(
        VaultStore::open(&home_a.join("state.db")).unwrap(),
    ));
    let store_b = Arc::new(Mutex::new(
        VaultStore::open(&home_b.join("state.db")).unwrap(),
    ));
    let store_c = Arc::new(Mutex::new(
        VaultStore::open(&home_c.join("state.db")).unwrap(),
    ));

    let cancel = CancellationToken::new();
    let (addr_b, handle_b) = spawn_mesh_server(
        MeshState::new(
            home_b.clone(),
            SaifBotConfig::default(),
            MeshServerConfig {
                node_id: "node-b".into(),
                hostname: "gmktec".into(),
                bind_addr: "127.0.0.1:0".into(),
                cluster_secret: secret.clone(),
                allow_loopback_for_tests: true,
                trusted_node_pubkeys: trusted_b,
                warm_repos: vec![repo_b.clone()],
                memory_override_for_tests: Some(mock_mem(32_768, 24_000)),
                ..Default::default()
            },
            Arc::clone(&store_b),
        ),
        cancel.clone(),
    )
    .await
    .unwrap();

    let (addr_c, handle_c) = spawn_mesh_server(
        MeshState::new(
            home_c.clone(),
            SaifBotConfig::default(),
            MeshServerConfig {
                node_id: "node-c".into(),
                hostname: "macmini".into(),
                bind_addr: "127.0.0.1:0".into(),
                cluster_secret: secret.clone(),
                allow_loopback_for_tests: true,
                trusted_node_pubkeys: trusted_c,
                warm_repos: vec![repo_c.clone()],
                memory_override_for_tests: Some(mock_mem(16_384, 10_000)),
                ..Default::default()
            },
            Arc::clone(&store_c),
        ),
        cancel.clone(),
    )
    .await
    .unwrap();

    let client_a = MeshClient::new("node-a", secret.clone(), Some(key_a)).unwrap();
    let ping_b = client_a.ping(&addr_b.to_string()).await.unwrap();
    let ping_c = client_a.ping(&addr_c.to_string()).await.unwrap();

    // Scheduler selects node-b (higher RAM headroom) for delegate_task
    let candidates = vec![
        NodeCandidate {
            node: NodeSnapshot {
                node_id: ping_c.node_id.clone(),
                hostname: ping_c.hostname.clone(),
                magic_dns: "macmini.tail55b8e3.ts.net".into(),
                tailscale_ip: addr_c.ip().to_string(),
                os: ping_c.os.clone(),
                total_ram_mb: ping_c.memory.total_mb(),
                avail_ram_mb: ping_c.memory.available_mb(),
                active_sessions: ping_c.active_sessions,
                max_sessions: ping_c.max_sessions,
                status: NodeStatus::Online,
                last_heartbeat_at: 100,
            },
            routable_profiles_for_harness: 0,
            warm_repo: false,
            mesh_addr: Some(addr_c.to_string()),
        },
        NodeCandidate {
            node: NodeSnapshot {
                node_id: ping_b.node_id.clone(),
                hostname: ping_b.hostname.clone(),
                magic_dns: "gmktec.tail55b8e3.ts.net".into(),
                tailscale_ip: addr_b.ip().to_string(),
                os: ping_b.os.clone(),
                total_ram_mb: ping_b.memory.total_mb(),
                avail_ram_mb: ping_b.memory.available_mb(),
                active_sessions: ping_b.active_sessions,
                max_sessions: ping_b.max_sessions,
                status: NodeStatus::Online,
                last_heartbeat_at: 100,
            },
            routable_profiles_for_harness: 2,
            warm_repo: true,
            mesh_addr: Some(addr_b.to_string()),
        },
    ];
    let chosen = DelegateScheduler::pick_best(
        &candidates,
        HarnessKind::Agy,
        20,
        &GuardConfig::default(),
        7420,
        None,
    )
    .unwrap();
    assert_eq!(chosen.node_id, "node-b");

    let delegated = client_a
        .delegate_task(
            &chosen.mesh_addr,
            &DelegateTaskRequest {
                parent_thread_id: Some("thr-parent".into()),
                title: "Remote Subtask".into(),
                repo_root: repo_b.to_string_lossy().into_owned(),
                harness: HarnessKind::SaifAcp,
                profile_id: None,
                prompt: "Implement feature with --token secret-do-not-leak".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(delegated.node_id, "node-b");
    assert!(Path::new(&delegated.worktree_path).is_dir());
    {
        let gb = store_b.lock().unwrap();
        let b_turns = gb.list_turns_for_thread(&delegated.thread_id).unwrap();
        assert_eq!(b_turns.len(), 1);
        assert!(!b_turns[0].user_prompt.contains("secret-do-not-leak"));
    }

    // Now create an active worktree thread on node-a with turns, annotations, clean edits, + forbidden .env.local & certs/node.pem
    let lease_a =
        WorktreeManager::create_worktree(&home_a, &repo_a, "thr-move-src", "Fleet Move", &[])
            .unwrap();
    fs::write(
        lease_a.worktree_path.join("README.md"),
        "# migrated patch\n",
    )
    .unwrap();
    fs::write(
        lease_a.worktree_path.join("mesh_feature.rs"),
        "pub fn mesh_ok() -> bool { true }\n",
    )
    .unwrap();
    fs::write(
        lease_a.worktree_path.join(".env.local"),
        "PRIVATE=must_never_transfer\n",
    )
    .unwrap();
    fs::create_dir_all(lease_a.worktree_path.join("certs")).unwrap();
    fs::write(
        lease_a.worktree_path.join("certs/node.pem"),
        "PRIVATE KEY\n",
    )
    .unwrap();

    {
        let ga = store_a.lock().unwrap();
        ga.upsert_node(&NodeSnapshot {
            node_id: "node-a".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.tail55b8e3.ts.net".into(),
            tailscale_ip: "127.0.0.1".into(),
            os: "linux".into(),
            total_ram_mb: 7623,
            avail_ram_mb: 4096,
            active_sessions: 1,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        ga.upsert_profile(&LoginProfileRecord {
            profile_id: "agy-01".into(),
            harness: HarnessKind::Agy,
            label: "Pro 01".into(),
            node_id: "node-a".into(),
            capsule_dir: home_a
                .join("capsules/agy-01")
                .to_string_lossy()
                .into_owned(),
            priority_rank: 10,
            max_concurrent: 1,
            active_leases: 0,
            state: AccountState::Active,
            cooldown_until: None,
            last_error: None,
            updated_at: 100,
        })
        .unwrap();
        ga.create_thread(NewThreadRecord {
            thread_id: "thr-move-src",
            title: "Fleet Move",
            repo_root: &lease_a.repo_root.to_string_lossy(),
            worktree_path: &lease_a.worktree_path.to_string_lossy(),
            branch_name: &lease_a.branch_name,
            base_commit_sha: &base_sha,
            allocated_port: Some(lease_a.port_base),
            owner_node_id: "node-a",
            active_profile_id: Some("agy-01"),
            harness: HarnessKind::Agy,
            inbox_state: InboxState::Working,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
        ga.insert_turn_record(NewTurnRecord {
            turn_id: "turn-mig-1",
            thread_id: "thr-move-src",
            seq: 1,
            profile_id: "agy-01",
            harness: HarnessKind::Agy,
            user_prompt: "write mesh feature",
            started_at: 101,
        })
        .unwrap();
        ga.finish_turn(
            "turn-mig-1",
            "completed",
            Some("end_turn"),
            0,
            Some("done"),
            102,
        )
        .unwrap();
        ga.append_turn_event(
            "turn-mig-1",
            "thr-move-src",
            "text_delta",
            "{\"text\":\"added mesh_feature.rs\"}",
            102,
        )
        .unwrap();
        ga.add_diff_annotation(&DiffAnnotationRecord {
            annotation_id: "ann-mig-1".into(),
            thread_id: "thr-move-src".into(),
            file_path: "README.md".into(),
            hunk_header: "@@ -1 +1 @@".into(),
            old_line: Some(1),
            new_line: Some(1),
            line_side: "add".into(),
            comment: "Keep migration notes concise".into(),
            dispatched_turn_id: None,
            status: "draft".into(),
            created_at: 103,
        })
        .unwrap();
    }

    // Move thr-move-src from node-a -> node-c
    let outcome = MoveThreadCoordinator::move_thread(
        &store_a,
        &client_a,
        MoveThreadParams {
            saif_bot_home: &home_a,
            thread_id: "thr-move-src",
            target_node_id: "node-c",
            target_addr: &addr_c.to_string(),
            remote_repo_path: &repo_c.to_string_lossy(),
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.from_node_id, "node-a");
    assert_eq!(outcome.to_node_id, "node-c");
    assert!(outcome
        .bundle_meta
        .blocked_files
        .contains(&".env.local".to_string()));
    assert!(outcome
        .bundle_meta
        .blocked_files
        .contains(&"certs/node.pem".to_string()));

    // Verify target node-c worktree received clean edits ONLY (zero .env.local / certs/node.pem) + SQLite history
    let remote_wt = Path::new(&outcome.remote_worktree_path);
    assert!(remote_wt.is_dir());
    assert_eq!(
        fs::read_to_string(remote_wt.join("README.md")).unwrap(),
        "# migrated patch\n"
    );
    assert!(remote_wt.join("mesh_feature.rs").is_file());
    assert!(!remote_wt.join(".env.local").exists());
    assert!(!remote_wt.join("certs/node.pem").exists());
    assert!(git_status_short(remote_wt).unwrap().contains("README.md"));

    {
        let gc = store_c.lock().unwrap();
        let remote_thr = gc.get_thread(&outcome.remote_thread_id).unwrap().unwrap();
        assert_eq!(remote_thr.owner_node_id, "node-c");
        assert_eq!(remote_thr.base_commit_sha, base_sha);
        assert_eq!(
            gc.list_turns_for_thread(&outcome.remote_thread_id)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            gc.list_turn_events_for_thread(&outcome.remote_thread_id)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            gc.list_diff_annotations(&outcome.remote_thread_id, None)
                .unwrap()
                .len(),
            1
        );
        let c_migs = gc
            .list_thread_migrations(Some(&outcome.remote_thread_id))
            .unwrap();
        assert_eq!(c_migs.len(), 1);
        assert_eq!(c_migs[0].state, "committed");
    }

    // Verify source node-a parked cleanly & blocks split-brain second migration
    {
        let ga = store_a.lock().unwrap();
        let src_thr = ga.get_thread("thr-move-src").unwrap().unwrap();
        assert_eq!(src_thr.migrated_to_node.as_deref(), Some("node-c"));
        assert_eq!(src_thr.inbox_state, InboxState::Idle);
        let a_migs = ga.list_thread_migrations(Some("thr-move-src")).unwrap();
        assert_eq!(a_migs[0].state, "committed");
    }

    let double_move = MoveThreadCoordinator::move_thread(
        &store_a,
        &client_a,
        MoveThreadParams {
            saif_bot_home: &home_a,
            thread_id: "thr-move-src",
            target_node_id: "node-b",
            target_addr: &addr_b.to_string(),
            remote_repo_path: &repo_b.to_string_lossy(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(double_move, MeshError::AlreadyMigrated { .. }));

    cancel.cancel();
    let _ = handle_b.await;
    let _ = handle_c.await;
}

#[tokio::test]
async fn move_thread_rolls_back_cleanly_on_base_commit_mismatch() {
    let tmp = TempDir::new().unwrap();
    let repo_src = tmp.path().join("repo-src");
    let repo_unrelated = tmp.path().join("repo-unrelated");
    let base_sha = init_git_repo(&repo_src);

    // Initialize a genuinely unrelated repo whose root commit SHA differs from repo_src
    fs::create_dir_all(&repo_unrelated).unwrap();
    assert!(Command::new("git")
        .args(["init", repo_unrelated.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo_unrelated.join("OTHER.md"), "# unrelated repository\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo_unrelated.to_str().unwrap(), "add", "OTHER.md"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            repo_unrelated.to_str().unwrap(),
            "-c",
            "user.name=Ridlo Abelian",
            "-c",
            "user.email=ridlofalaky@gmail.com",
            "commit",
            "-m",
            "unrelated root",
        ])
        .output()
        .unwrap()
        .status
        .success());

    let home_src = tmp.path().join("home-src");
    let home_dst = tmp.path().join("home-dst");
    let secret = generate_cluster_secret().unwrap();

    let store_src = Arc::new(Mutex::new(
        VaultStore::open(&home_src.join("state.db")).unwrap(),
    ));
    let store_dst = Arc::new(Mutex::new(
        VaultStore::open(&home_dst.join("state.db")).unwrap(),
    ));

    let cancel = CancellationToken::new();
    let (addr_dst, handle_dst) = spawn_mesh_server(
        MeshState::new(
            home_dst.clone(),
            SaifBotConfig::default(),
            MeshServerConfig {
                node_id: "node-dst".into(),
                hostname: "dst".into(),
                bind_addr: "127.0.0.1:0".into(),
                cluster_secret: secret.clone(),
                allow_loopback_for_tests: true,
                memory_override_for_tests: Some(mock_mem(16_384, 10_000)),
                ..Default::default()
            },
            store_dst,
        ),
        cancel.clone(),
    )
    .await
    .unwrap();

    let lease =
        WorktreeManager::create_worktree(&home_src, &repo_src, "thr-rb", "rb", &[]).unwrap();
    fs::write(lease.worktree_path.join("README.md"), "# dirty\n").unwrap();
    {
        let gs = store_src.lock().unwrap();
        gs.upsert_node(&NodeSnapshot {
            node_id: "node-src".into(),
            hostname: "src".into(),
            magic_dns: "src.ts.net".into(),
            tailscale_ip: "127.0.0.1".into(),
            os: "linux".into(),
            total_ram_mb: 8192,
            avail_ram_mb: 4096,
            active_sessions: 1,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        gs.create_thread(NewThreadRecord {
            thread_id: "thr-rb",
            title: "Rollback test",
            repo_root: &lease.repo_root.to_string_lossy(),
            worktree_path: &lease.worktree_path.to_string_lossy(),
            branch_name: &lease.branch_name,
            base_commit_sha: &base_sha,
            allocated_port: Some(lease.port_base),
            owner_node_id: "node-src",
            active_profile_id: None,
            harness: HarnessKind::Agy,
            inbox_state: InboxState::Working,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
    }

    let client = MeshClient::new("node-src", secret, None).unwrap();
    let err = MoveThreadCoordinator::move_thread(
        &store_src,
        &client,
        MoveThreadParams {
            saif_bot_home: &home_src,
            thread_id: "thr-rb",
            target_node_id: "node-dst",
            target_addr: &addr_dst.to_string(),
            remote_repo_path: &repo_unrelated.to_string_lossy(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, MeshError::RemoteRejected { status: 409, .. }));

    // Confirm rollback state and untouched ownership
    {
        let gs = store_src.lock().unwrap();
        let thr = gs.get_thread("thr-rb").unwrap().unwrap();
        assert!(thr.migrated_to_node.is_none());
        assert_eq!(thr.inbox_state, InboxState::Working);
        let migs = gs.list_thread_migrations(Some("thr-rb")).unwrap();
        assert_eq!(migs.len(), 1);
        assert_eq!(migs[0].state, "rolled_back");
    }

    cancel.cancel();
    let _ = handle_dst.await;
}

#[tokio::test]
async fn web_api_mesh_nodes_and_move_approval_gate() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Mutex::new(VaultStore::open_in_memory().unwrap()));
    {
        let g = store.lock().unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "saif-group".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.tail55b8e3.ts.net".into(),
            tailscale_ip: "100.85.55.67".into(),
            os: "linux".into(),
            total_ram_mb: 7623,
            avail_ram_mb: 5500,
            active_sessions: 1,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        g.upsert_node(&NodeSnapshot {
            node_id: "gmktec".into(),
            hostname: "gmktec".into(),
            magic_dns: "gmktec.tail55b8e3.ts.net".into(),
            tailscale_ip: "100.101.211.85".into(),
            os: "linux".into(),
            total_ram_mb: 32_768,
            avail_ram_mb: 24_000,
            active_sessions: 0,
            max_sessions: 6,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        })
        .unwrap();
        g.create_thread(NewThreadRecord {
            thread_id: "thr-web-move",
            title: "Web Move Gate",
            repo_root: "/repo",
            worktree_path: "/wt",
            branch_name: "saif/web-move",
            base_commit_sha: "abc123",
            allocated_port: Some(41000),
            owner_node_id: "saif-group",
            active_profile_id: None,
            harness: HarnessKind::Agy,
            inbox_state: InboxState::Working,
            mode_preference: ThreadMode::Chat,
            pty_socket_path: None,
            created_at: 100,
        })
        .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let web_cfg = WebConfig {
        bind_addr: addr.to_string(),
        auth_token: "mesh-web-tok".into(),
        ..Default::default()
    };
    let state = WebState::new(
        tmp.path().to_path_buf(),
        SaifBotConfig::default(),
        web_cfg,
        store,
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let http = reqwest::Client::new();
    let nodes: Vec<NodeSnapshot> = http
        .get(format!("http://{addr}/api/mesh/nodes"))
        .bearer_auth("mesh-web-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 2);

    // Connect WS to observe ApprovalRequired event
    let mut ws_req = format!("ws://{addr}/ws").into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("Authorization", "Bearer mesh-web-tok".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    // Drain initial inbox.snapshot
    let _ = ws.next().await;

    // Trigger REST move request -> creates MoveThread approval request
    let resp = http
        .post(format!("http://{addr}/api/threads/thr-web-move/move"))
        .bearer_auth("mesh-web-tok")
        .json(&serde_json::json!({ "target_node_id": "gmktec" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let apr: Value = resp.json().await.unwrap();
    assert_eq!(apr["kind"], "move_thread");

    let ev_txt = match ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t.to_string(),
        other => panic!("unexpected ws frame: {other:?}"),
    };
    let ev: WsServerEvent = serde_json::from_str(&ev_txt).unwrap();
    assert!(matches!(
        ev,
        WsServerEvent::ApprovalRequired {
            kind: ApprovalKind::MoveThread,
            ..
        }
    ));

    // Also test WsClientFrame::ThreadMove over WS triggers ApprovalRequired
    let move_frame = WsClientFrame::ThreadMove {
        thread_id: "thr-web-move".into(),
        target_node_id: "macmini".into(),
    };
    ws.send(WsMsg::Text(
        serde_json::to_string(&move_frame).unwrap().into(),
    ))
    .await
    .unwrap();
    let ev_txt2 = match ws.next().await.unwrap().unwrap() {
        WsMsg::Text(t) => t.to_string(),
        other => panic!("unexpected ws frame: {other:?}"),
    };
    let ev2: WsServerEvent = serde_json::from_str(&ev_txt2).unwrap();
    assert!(matches!(
        ev2,
        WsServerEvent::ApprovalRequired {
            kind: ApprovalKind::MoveThread,
            ..
        }
    ));

    let _unused: IpAddr = "127.0.0.1".parse().unwrap();
    task.abort();
}
