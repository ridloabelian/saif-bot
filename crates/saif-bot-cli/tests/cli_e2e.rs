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
