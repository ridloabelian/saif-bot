use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use saif_bot_core::{
    AccountState, FallbackChainPolicy, HarnessKind, InboxState, LoginProfileRecord, NodeSnapshot,
    NodeStatus, ThreadMode,
};
use saif_bot_git::{export_clean_patch_bundle, verify_and_apply_patch_bundle};
use saif_bot_runtime::harness_probe::resolve_binary_path;
use saif_bot_runtime::{
    run_acp_client_io, AdapterError, AdapterEvent, AdapterFactory, FallbackExecutor,
    HarnessAdapter, PtyIpcServerMsg, PtySessionConfig, PtySocketClient, PtySocketServer,
    PtySupervisor, TurnOutput, TurnRequest,
};
use saif_bot_vault::{NewThreadRecord, SecretScope, VaultStore};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn pty_mux_survives_client_disconnect_and_replays_scrollback() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("wave2-pty.sock");

    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), "/bin:/usr/bin".to_string());
    let sup = PtySupervisor::spawn(PtySessionConfig {
        thread_id: "thr-e2e-pty".into(),
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            "echo E2E_PTY_ALPHA; sleep 0.25; echo E2E_PTY_BETA; sleep 0.35".into(),
        ],
        cwd: tmp.path().to_path_buf(),
        env,
        cols: 80,
        rows: 24,
        scrollback_limit_bytes: 65536,
    })
    .unwrap();
    let _srv = PtySocketServer::bind(sock_path.clone(), Arc::clone(&sup)).unwrap();

    let mut c1 = PtySocketClient::connect(&sock_path).await.unwrap();
    let first = c1.read_msg().await.unwrap().unwrap();
    assert!(matches!(first, PtyIpcServerMsg::Snapshot { .. }));
    c1.detach().await.unwrap();
    drop(c1);

    tokio::time::sleep(std::time::Duration::from_millis(350)).await;

    let mut c2 = PtySocketClient::connect(&sock_path).await.unwrap();
    let snap = c2.read_msg().await.unwrap().unwrap();
    let PtyIpcServerMsg::Snapshot { scrollback_b64, .. } = snap else {
        panic!("expected Snapshot on reconnect");
    };
    let decoded =
        String::from_utf8_lossy(&BASE64.decode(scrollback_b64.as_bytes()).unwrap()).into_owned();
    assert!(decoded.contains("E2E_PTY_ALPHA"), "got: {decoded:?}");
    assert!(decoded.contains("E2E_PTY_BETA"), "got: {decoded:?}");
}

struct E2eFallbackFactory;

#[async_trait]
impl AdapterFactory for E2eFallbackFactory {
    fn build(
        &self,
        profile: &LoginProfileRecord,
        _saif_bot_home: &Path,
        _scope: &SecretScope,
    ) -> Result<Box<dyn HarnessAdapter>, AdapterError> {
        Ok(Box::new(E2eMockAdapter {
            harness: profile.harness,
            profile_id: profile.profile_id.clone(),
        }))
    }
}

struct E2eMockAdapter {
    harness: HarnessKind,
    profile_id: String,
}

#[async_trait]
impl HarnessAdapter for E2eMockAdapter {
    fn harness_kind(&self) -> HarnessKind {
        self.harness
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        _cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        if self.profile_id == "agy-01" {
            let _ = events.send(AdapterEvent::ToolComplete {
                name: "inspect_repo".into(),
                output_preview: "clean".into(),
                ok: true,
            });
            return Err(AdapterError::RateLimited {
                retry_after_secs: Some(240),
                detail: "HTTP 429 from primary".into(),
            });
        }
        assert!(req.prompt.contains("inspect_repo: ok"));
        let _ = events.send(AdapterEvent::TextDelta("handoff_ok".into()));
        Ok(TurnOutput {
            external_session_id: "claude-sid-99".into(),
            stop_reason: "end_turn".into(),
            final_text: "handoff_ok".into(),
            tool_summaries: vec![],
        })
    }
}

#[tokio::test]
async fn mid_turn_429_fallback_preserves_checkpoint_and_releases_leases() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(Mutex::new(VaultStore::open(&db_path).unwrap()));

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
                avail_ram_mb: 5500,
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
            guard
                .upsert_profile(&LoginProfileRecord {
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
        guard
            .create_thread(NewThreadRecord {
                thread_id: "thr-wave2-fb",
                title: "Wave 2 fallback",
                repo_root: tmp.path().to_str().unwrap(),
                worktree_path: tmp.path().to_str().unwrap(),
                branch_name: "saif/wave2",
                base_commit_sha: "abc123",
                allocated_port: Some(41010),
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
    let factory = E2eFallbackFactory;
    let scope = SecretScope::empty(false, true);
    let exec = FallbackExecutor {
        store: Arc::clone(&store),
        policy: &policy,
        factory: &factory,
        saif_bot_home: tmp.path(),
        scope: &scope,
    };

    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let report = exec
        .execute_turn(
            "thr-wave2-fb",
            1,
            Some("agy-01"),
            None,
            "finish work",
            tmp.path(),
            4,
            ev_tx,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.active_profile_id, "claude-01");
    assert_eq!(report.fallback_count, 1);
    let guard = store.lock().unwrap();
    assert_eq!(
        guard.get_profile("agy-01").unwrap().unwrap().active_leases,
        0
    );
    assert_eq!(
        guard.get_profile("agy-01").unwrap().unwrap().state,
        AccountState::ParkedCooldown
    );
    assert_eq!(
        guard
            .get_profile("claude-01")
            .unwrap()
            .unwrap()
            .active_leases,
        0
    );
    assert!(!guard.search_turns_fts("handoff_ok", 5).unwrap().is_empty());
}

#[tokio::test]
async fn acp_client_handles_streaming_and_cancel_plus_live_saif_acp_handshake() {
    // Part A: Mock duplex cancel verification
    let (client_w, mut srv_r) = duplex(16384);
    let (mut srv_w, client_r) = duplex(16384);
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();

    let srv_task = tokio::spawn(async move {
        let mut lines = BufReader::new(&mut srv_r).lines();
        let _ = lines.next_line().await.unwrap().unwrap();
        srv_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":1}}\n")
            .await
            .unwrap();
        let _ = lines.next_line().await.unwrap().unwrap();
        srv_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"sessionId\":\"acp-c\"}}\n")
            .await
            .unwrap();
        let _ = lines.next_line().await.unwrap().unwrap();
        cancel_trigger.cancel();
        let cancel_msg = lines.next_line().await.unwrap().unwrap();
        let v: Value = serde_json::from_str(&cancel_msg).unwrap();
        assert_eq!(v["method"], "session/cancel");
        assert_eq!(v["params"]["sessionId"], "acp-c");
    });

    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let req = TurnRequest {
        thread_id: "thr-cancel".into(),
        external_session_id: None,
        prompt: "slow task".into(),
        cwd: std::path::PathBuf::from("/tmp"),
        extra_env: BTreeMap::new(),
    };
    let res = run_acp_client_io(BufReader::new(client_r), client_w, &req, ev_tx, cancel).await;
    assert!(matches!(res, Err(AdapterError::Cancelled)));
    srv_task.await.unwrap();

    // Part B: Live handshake against local `saif-acp` binary (initialize + session/new + session/load)
    if let Some(saif_acp_bin) = resolve_binary_path("saif-acp") {
        let tmp = TempDir::new().unwrap();
        let mut child = tokio::process::Command::new(saif_acp_bin)
            .env("SAIF_HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut out_lines = BufReader::new(stdout).lines();

        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":1}}\n")
            .await
            .unwrap();
        let init_line = out_lines.next_line().await.unwrap().unwrap();
        let init_v: Value = serde_json::from_str(&init_line).unwrap();
        assert_eq!(init_v["result"]["agentInfo"]["name"], "saif-acp");

        let cwd_json = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": tmp.path() }
        });
        stdin
            .write_all(format!("{cwd_json}\n").as_bytes())
            .await
            .unwrap();
        let new_line = out_lines.next_line().await.unwrap().unwrap();
        let new_v: Value = serde_json::from_str(&new_line).unwrap();
        let sid = new_v["result"]["sessionId"].as_str().unwrap().to_string();
        assert!(sid.starts_with("acp-"));

        let load_json = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/load",
            "params": { "sessionId": sid, "cwd": tmp.path() }
        });
        stdin
            .write_all(format!("{load_json}\n").as_bytes())
            .await
            .unwrap();
        let load_line = out_lines.next_line().await.unwrap().unwrap();
        let load_v: Value = serde_json::from_str(&load_line).unwrap();
        assert_eq!(load_v["result"]["sessionId"], sid);
        let _ = child.kill().await;
    }
}

#[test]
fn worktree_clean_patch_bundle_blocks_secrets_and_applies_cleanly() {
    let tmp = TempDir::new().unwrap();
    let repo1 = tmp.path().join("repo1");
    let repo2 = tmp.path().join("repo2");
    fs::create_dir_all(&repo1).unwrap();

    assert!(Command::new("git")
        .args(["init", repo1.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo1.join("lib.rs"), "pub fn v() -> u8 { 1 }\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo1.to_str().unwrap(), "add", "lib.rs"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new("git")
        .args([
            "-C",
            repo1.to_str().unwrap(),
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

    assert!(Command::new("git")
        .args(["clone", repo1.to_str().unwrap(), repo2.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    fs::write(repo1.join("lib.rs"), "pub fn v() -> u8 { 2 }\n").unwrap();
    fs::write(repo1.join(".env.local"), "SECRET=123\n").unwrap();
    fs::create_dir_all(repo1.join("certs")).unwrap();
    fs::write(repo1.join("certs/node.pem"), "KEY\n").unwrap();

    let bundle = tmp.path().join("clean.tar.gz");
    let meta = export_clean_patch_bundle(&repo1, "thr-clean", "{}", &bundle).unwrap();
    assert!(meta.blocked_files.contains(&".env.local".to_string()));
    assert!(meta.blocked_files.contains(&"certs/node.pem".to_string()));
    assert!(meta.included_files.contains(&"lib.rs".to_string()));

    verify_and_apply_patch_bundle(&repo2, &bundle, &meta.patch_sha256).unwrap();
    assert_eq!(
        fs::read_to_string(repo2.join("lib.rs")).unwrap(),
        "pub fn v() -> u8 { 2 }\n"
    );
    assert!(!repo2.join(".env.local").exists());
    assert!(!repo2.join("certs/node.pem").exists());
}
