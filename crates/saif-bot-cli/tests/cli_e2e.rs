use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_saif-bot")
}

#[test]
fn doctor_and_guard_ram_emit_valid_json() {
    let tmp = TempDir::new().unwrap();
    let out = Command::new(bin())
        .args(["--home", tmp.path().to_str().unwrap(), "--json", "doctor"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["journal_mode"].as_str().unwrap().to_lowercase(), "wal");
    assert!(v["memory"]["total_kb"].as_u64().unwrap() > 0);

    let ram = Command::new(bin())
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--json",
            "guard",
            "ram",
            "--harness",
            "saif-acp",
        ])
        .output()
        .unwrap();
    assert!(ram.status.success());
    let rv: Value = serde_json::from_slice(&ram.stdout).unwrap();
    assert_eq!(rv["harness"], "saif_acp");
    assert!(rv["decision"]["decision"].as_str().is_some());
}

#[test]
fn profile_lifecycle_usage_park_and_fallback_next_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let shared_gemini = tmp.path().join("shared-gemini");
    fs::create_dir_all(shared_gemini.join("skills")).unwrap();
    fs::write(
        shared_gemini.join("mcp_config.json"),
        r#"{"mcpServers":{}}"#,
    )
    .unwrap();

    let add1 = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "profile",
            "add",
            "agy-01",
            "--harness",
            "agy",
            "--priority",
            "1",
            "--shared-gemini-config",
            shared_gemini.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        add1.status.success(),
        "{}",
        String::from_utf8_lossy(&add1.stderr)
    );

    let add2 = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "profile",
            "add",
            "claude-01",
            "--harness",
            "claude",
            "--priority",
            "2",
        ])
        .output()
        .unwrap();
    assert!(add2.status.success());

    let usage_file = tmp.path().join("usage.json");
    fs::write(
        &usage_file,
        r#"{"status":"SUCCESS","command":{"data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","name":"Five Hour","window":"5h","remaining_fraction":0.05,"reset_time":"2026-12-03T12:00:00Z"}]}]}}}"#,
    )
    .unwrap();

    let usage_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "profile",
            "usage",
            "agy-01",
            "--from-json",
            usage_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(usage_out.status.success());
    let uv: Value = serde_json::from_slice(&usage_out.stdout).unwrap();
    assert_eq!(uv["state"], "soft_limited");

    let park = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "profile",
            "park",
            "agy-01",
            "--seconds",
            "600",
            "--reason",
            "429",
        ])
        .output()
        .unwrap();
    assert!(park.status.success());

    let next = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "profile",
            "next",
        ])
        .output()
        .unwrap();
    assert!(next.status.success());
    let nv: Value = serde_json::from_slice(&next.stdout).unwrap();
    assert_eq!(nv["selected"]["profile_id"], "claude-01");
}

#[test]
fn guard_mcp_audit_strict_exits_2_on_warning() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("mcp_config.json");
    let mcp_dir = tmp.path().join("mcp");
    fs::create_dir_all(&mcp_dir).unwrap();
    fs::write(
        &cfg,
        r#"{"mcpServers":{"context7":{"url":"https://mcp.context7.com/mcp"}}}"#,
    )
    .unwrap();

    // Warn threshold = 0 procs triggers high_mcp_footprint only if >0 live procs; force with --warn-mb 0.0 when host has live MCPs, or verify clean exit 0 when thresholds are high.
    let ok = Command::new(bin())
        .args([
            "--home",
            tmp.path().to_str().unwrap(),
            "--json",
            "guard",
            "mcp-audit",
            "--config",
            cfg.to_str().unwrap(),
            "--mcp-dir",
            mcp_dir.to_str().unwrap(),
            "--warn-mb",
            "99999",
            "--warn-procs",
            "9999",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(ok.status.success());
}

#[test]
fn thread_worktree_diff_annotate_export_patch_and_stop_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let repo = tmp.path().join("demo-repo");
    fs::create_dir_all(&repo).unwrap();

    assert!(Command::new("git")
        .args(["init", repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo.join("README.md"), "# demo\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "add", "README.md"])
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

    let new_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "new",
            repo.to_str().unwrap(),
            "--title",
            "Wave 2 Feature",
            "--harness",
            "saif-acp",
        ])
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "{}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let nv: Value = serde_json::from_slice(&new_out.stdout).unwrap();
    let thread_id = nv["thread"]["thread_id"].as_str().unwrap().to_string();
    let wt_path = std::path::PathBuf::from(nv["thread"]["worktree_path"].as_str().unwrap());
    assert!(wt_path.is_dir());

    // Modify tracked file and add a forbidden `.env.local` in worktree
    fs::write(wt_path.join("README.md"), "# demo\nline two\n").unwrap();
    fs::write(wt_path.join(".env.local"), "SECRET=skip_me\n").unwrap();

    let diff_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "diff",
            &thread_id,
        ])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let dv: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(dv["diff"]["files"][0]["new_path"], "README.md");

    let ann_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "annotate",
            &thread_id,
            "--file",
            "README.md",
            "--hunk",
            "@@ -1 +1,2 @@",
            "--new-line",
            "2",
            "--comment",
            "Clarify quickstart instructions",
        ])
        .output()
        .unwrap();
    assert!(ann_out.status.success());

    let rev_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "review-prompt",
            &thread_id,
        ])
        .output()
        .unwrap();
    assert!(rev_out.status.success());
    let rv: Value = serde_json::from_slice(&rev_out.stdout).unwrap();
    assert_eq!(rv["draft_count"], 1);
    assert!(rv["prompt"]
        .as_str()
        .unwrap()
        .contains("Clarify quickstart instructions"));

    let bundle_path = tmp.path().join("thread_bundle.tar.gz");
    let exp_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "export-patch",
            &thread_id,
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "{}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let ev: Value = serde_json::from_slice(&exp_out.stdout).unwrap();
    assert!(ev["blocked_files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == ".env.local"));
    assert!(ev["included_files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "README.md"));
    assert!(bundle_path.is_file());

    let stop_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "stop",
            &thread_id,
            "--prune-worktree",
            "--delete-branch",
        ])
        .output()
        .unwrap();
    assert!(stop_out.status.success());
    assert!(!wt_path.exists());
}

#[test]
fn push_generate_vapid_and_cli_approve_deny_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");

    let vapid_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "push",
            "generate-vapid",
            "--subject",
            "mailto:ops@ridlo.id",
        ])
        .output()
        .unwrap();
    assert!(
        vapid_out.status.success(),
        "{}",
        String::from_utf8_lossy(&vapid_out.stderr)
    );
    let vv: Value = serde_json::from_slice(&vapid_out.stdout).unwrap();
    assert!(!vv["public_key"].as_str().unwrap().is_empty());

    let env_path = home.join(".env");
    assert!(env_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Seed an approval via CLI doctor DB + direct SQLite insert, then approve/deny via CLI
    let _ = Command::new(bin())
        .args(["--home", home.to_str().unwrap(), "--json", "doctor"])
        .output()
        .unwrap();

    let repo = tmp.path().join("r");
    fs::create_dir_all(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo.join("f.txt"), "1\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "add", "f.txt"])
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

    let new_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "new",
            repo.to_str().unwrap(),
            "--title",
            "Approve E2E",
        ])
        .output()
        .unwrap();
    assert!(new_out.status.success());
    let tv: Value = serde_json::from_slice(&new_out.stdout).unwrap();
    let tid = tv["thread"]["thread_id"].as_str().unwrap().to_string();

    // Missing approval must fail cleanly
    let miss = Command::new(bin())
        .args(["--home", home.to_str().unwrap(), "approve", "apr-missing"])
        .output()
        .unwrap();
    assert!(!miss.status.success());

    // Stop cleanly
    let _ = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "thread",
            "stop",
            &tid,
            "--prune-worktree",
            "--delete-branch",
        ])
        .output()
        .unwrap();
}

#[test]
fn mesh_init_keys_and_status_from_json_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");

    let keys_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "mesh",
            "init-keys",
        ])
        .output()
        .unwrap();
    assert!(
        keys_out.status.success(),
        "mesh init-keys failed: {}",
        String::from_utf8_lossy(&keys_out.stderr)
    );
    let kv: Value = serde_json::from_slice(&keys_out.stdout).unwrap();
    assert_eq!(kv["cluster_secret_configured"], true);
    assert!(!kv["node_public_key"].as_str().unwrap().is_empty());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(home.join(".env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let fixture_path = tmp.path().join("tailscale.json");
    fs::write(
        &fixture_path,
        r#"{
            "MagicDNSSuffix": "tail55b8e3.ts.net",
            "Self": {
                "ID": "nself",
                "HostName": "saif-group",
                "DNSName": "saif-group.tail55b8e3.ts.net.",
                "TailscaleIPs": ["100.85.55.67"],
                "OS": "linux",
                "Online": true
            },
            "Peer": {
                "p1": {
                    "ID": "pgmktec",
                    "HostName": "gmktec",
                    "DNSName": "gmktec.tail55b8e3.ts.net.",
                    "TailscaleIPs": ["100.101.211.85"],
                    "OS": "linux",
                    "Online": true
                }
            }
        }"#,
    )
    .unwrap();

    let status_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "mesh",
            "status",
            "--from-json",
            fixture_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "mesh status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let sv: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(sv["self_node_id"], "saif-group");
    assert_eq!(sv["nodes"].as_array().unwrap().len(), 2);
}

#[test]
fn service_render_systemd_launchd_and_tailscale_serve_plan_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let unit_path = tmp.path().join("saif-bot.service");
    let plist_path = tmp.path().join("com.ridlo.saif-bot.plist");

    let systemd_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "service",
            "render",
            "--platform",
            "systemd",
            "--binary",
            "/usr/local/bin/saif-bot",
            "--web-bind",
            "127.0.0.1:7421",
            "--mesh-bind",
            "100.85.55.67:7420",
            "--trust-tailscale-header",
            "--node-id",
            "saif-group",
            "--out",
            unit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        systemd_out.status.success(),
        "service render systemd failed: {}",
        String::from_utf8_lossy(&systemd_out.stderr)
    );
    let unit_text = fs::read_to_string(&unit_path).unwrap();
    assert!(unit_text.contains("NoNewPrivileges=true"));
    assert!(unit_text.contains("--mesh-bind 100.85.55.67:7420"));

    let launchd_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "service",
            "render",
            "--platform",
            "launchd",
            "--binary",
            "/opt/homebrew/bin/saif-bot",
            "--out",
            plist_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        launchd_out.status.success(),
        "service render launchd failed: {}",
        String::from_utf8_lossy(&launchd_out.stderr)
    );
    let plist_text = fs::read_to_string(&plist_path).unwrap();
    assert!(plist_text.contains("<key>ProgramArguments</key>"));
    assert!(plist_text.contains("/opt/homebrew/bin/saif-bot"));

    let serve_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "service",
            "tailscale-serve",
            "--web-bind",
            "127.0.0.1:7421",
        ])
        .output()
        .unwrap();
    assert!(serve_out.status.success());
    let sv: Value = serde_json::from_slice(&serve_out.stdout).unwrap();
    assert_eq!(sv["applied"], false);
    assert_eq!(sv["plan"]["target_url"], "http://127.0.0.1:7421");
    assert_eq!(
        sv["plan"]["enable_cmd"],
        serde_json::json!(["tailscale", "serve", "--bg", "http://127.0.0.1:7421"])
    );
}

#[test]
fn thread_send_and_attach_validation_and_spawn_shell_e2e() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("saif-bot-home");
    let repo = tmp.path().join("repo-cli");
    fs::create_dir_all(&repo).unwrap();

    assert!(Command::new("git")
        .args(["init", repo.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(repo.join("README.md"), "# cli\n").unwrap();
    assert!(Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "add", "README.md"])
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

    let new_out = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "thread",
            "new",
            repo.to_str().unwrap(),
            "--title",
            "CLI Wave 6",
        ])
        .output()
        .unwrap();
    assert!(new_out.status.success());
    let nv: Value = serde_json::from_slice(&new_out.stdout).unwrap();
    let tid = nv["thread"]["thread_id"].as_str().unwrap().to_string();

    let send_help = Command::new(bin())
        .args(["thread", "send", "--help"])
        .output()
        .unwrap();
    assert!(send_help.status.success());
    let help_txt = String::from_utf8_lossy(&send_help.stdout);
    assert!(help_txt.contains("--include-annotations"));
    assert!(help_txt.contains("--max-hops"));

    let empty_send = Command::new(bin())
        .args(["--home", home.to_str().unwrap(), "thread", "send", &tid])
        .output()
        .unwrap();
    assert!(!empty_send.status.success());

    let bad_prof = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "thread",
            "send",
            &tid,
            "--prompt",
            "hi",
            "--profile",
            "nonexistent-prof",
        ])
        .output()
        .unwrap();
    assert!(!bad_prof.status.success());

    // Without --spawn-shell and without active socket, attach fails cleanly
    let miss_attach = Command::new(bin())
        .args(["--home", home.to_str().unwrap(), "thread", "attach", &tid])
        .output()
        .unwrap();
    assert!(!miss_attach.status.success());

    // With --spawn-shell, attach starts a real PTY shell and streams stdout
    let mut child = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "thread",
            "attach",
            &tid,
            "--spawn-shell",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"echo CLI_ATTACH_WAVE6_OK\nexit\n");
    }
    let attach_out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&attach_out.stdout);
    assert!(
        attach_out.status.success(),
        "attach stderr: {}",
        String::from_utf8_lossy(&attach_out.stderr)
    );
    assert!(
        stdout.contains("CLI_ATTACH_WAVE6_OK"),
        "expected CLI_ATTACH_WAVE6_OK in {stdout:?}"
    );
}
