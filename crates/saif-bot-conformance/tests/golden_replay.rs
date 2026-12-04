use saif_bot_conformance::cases_dir;
use saif_bot_core::{
    format_resize_frame, is_forbidden_migration_path, parse_resize_frame, redact_sensitive_text,
    DiffAnnotationPayload, FallbackChainPolicy, GuardConfig, HarnessKind, LoginProfileRecord,
    NodeSnapshot, NodeStatus, TerminalScreenBuffer,
};
use saif_bot_git::{format_diff_review_prompt, parse_unified_diff, DiffLineKind};
use saif_bot_mesh::{
    is_tailscale_ip, parse_tailscale_status_json, DelegateScheduler, NodeCandidate,
};
use saif_bot_runtime::{
    classify_server_entry, parse_proc_meminfo, AdmissionDecision, ConfiguredMcpServer,
    HostMemorySnapshot, InboxDetector, InboxSignals, McpAuditReport, McpAuditSummary,
    McpConfigReport, McpServerKind, SaifGuard,
};
use saif_bot_vault::{
    classify_quota_state, parse_agy_usage_json, CandidateProfile, FailureSignal, FallbackFsm,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn load_jsonl(filename: &str) -> Vec<Value> {
    let path = cases_dir().join(filename);
    let raw = fs::read_to_string(&path).expect("read conformance file");
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid jsonl row"))
        .collect()
}

#[test]
fn replay_secret_redaction_suite() {
    let rows = load_jsonl("secret_redaction.jsonl");
    assert!(rows.len() >= 12);

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "redact_text" => {
                let input = row["input"].as_str().unwrap();
                let expected = row["expected"].as_str().unwrap();
                assert_eq!(redact_sensitive_text(input), expected, "case {id}");
            }
            "forbidden_path" => {
                let path = row["path"].as_str().unwrap();
                let expected = row["expected"].as_bool().unwrap();
                assert_eq!(is_forbidden_migration_path(path), expected, "case {id}");
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}

#[test]
fn replay_quota_and_fallback_suite() {
    let rows = load_jsonl("quota_and_fallback.jsonl");
    assert!(rows.len() >= 10);
    let policy = FallbackChainPolicy::default();

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "agy_usage" => {
                let payload_str = serde_json::to_string(&row["payload"]).unwrap();
                let expected_ok = row["expected_ok"].as_bool().unwrap();
                let res = parse_agy_usage_json(&payload_str);
                assert_eq!(res.is_ok(), expected_ok, "case {id}");
                if expected_ok {
                    let report = res.unwrap();
                    let state = classify_quota_state(&report, policy.soft_limit_fraction);
                    assert_eq!(
                        state.as_str(),
                        row["expected_state"].as_str().unwrap(),
                        "case {id}"
                    );
                    if let Some(bucket_id) = row["expected_null_reset_bucket"].as_str() {
                        let b = report
                            .buckets
                            .iter()
                            .find(|b| b.bucket_id == bucket_id)
                            .expect("bucket exists");
                        assert_eq!(b.reset_time, None, "case {id}");
                    }
                }
            }
            "failure_transition" => {
                let signal: FailureSignal =
                    serde_json::from_value(row["signal"].clone()).expect("signal");
                let attempt = row["attempt"].as_u64().unwrap() as u32;
                let now_epoch = row["now_epoch"].as_i64().unwrap();
                let out = FallbackFsm::on_failure(&signal, attempt, now_epoch, &policy);
                assert_eq!(
                    out.next_state.as_str(),
                    row["expected_state"].as_str().unwrap(),
                    "case {id}"
                );
                assert_eq!(
                    out.cooldown_until,
                    row["expected_cooldown_until"].as_i64(),
                    "case {id}"
                );
            }
            "cooldown_recovery" => {
                let now_epoch = row["now_epoch"].as_i64().unwrap();
                let mut records: Vec<LoginProfileRecord> = row["profiles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| LoginProfileRecord {
                        profile_id: p["profile_id"].as_str().unwrap().to_string(),
                        harness: HarnessKind::Agy,
                        label: "test".into(),
                        node_id: "local".into(),
                        capsule_dir: "/tmp".into(),
                        priority_rank: 1,
                        max_concurrent: 1,
                        active_leases: 0,
                        state: p["state"].as_str().unwrap().parse().unwrap(),
                        cooldown_until: p["cooldown_until"].as_i64(),
                        last_error: None,
                        updated_at: 0,
                    })
                    .collect();
                let recovered = FallbackFsm::recover_cooldowns(&mut records, now_epoch);
                let expected: Vec<String> = row["expected_recovered"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(recovered, expected, "case {id}");
            }
            "select_next" => {
                let exclude = row["exclude"].as_str();
                let now_epoch = row["now_epoch"].as_i64().unwrap();
                let candidates: Vec<CandidateProfile> = row["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| CandidateProfile {
                        record: LoginProfileRecord {
                            profile_id: c["profile_id"].as_str().unwrap().to_string(),
                            harness: c["harness"].as_str().unwrap().parse().unwrap(),
                            label: "test".into(),
                            node_id: "local".into(),
                            capsule_dir: "/tmp".into(),
                            priority_rank: c["priority_rank"].as_i64().unwrap() as i32,
                            max_concurrent: 1,
                            active_leases: 0,
                            state: c["state"].as_str().unwrap().parse().unwrap(),
                            cooldown_until: None,
                            last_error: None,
                            updated_at: 0,
                        },
                        min_quota_fraction: c["min_quota"].as_f64(),
                    })
                    .collect();
                let picked = FallbackFsm::select_next(&candidates, exclude, &policy, now_epoch)
                    .map(|c| c.record.profile_id.as_str());
                assert_eq!(picked, row["expected_selected"].as_str(), "case {id}");
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}

#[test]
fn replay_admission_guard_suite() {
    let rows = load_jsonl("admission_guard.jsonl");
    assert!(rows.len() >= 8);
    let cfg = GuardConfig::default();

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "meminfo_parse" => {
                let snap = parse_proc_meminfo(row["raw"].as_str().unwrap()).unwrap();
                assert_eq!(
                    snap.total_mb(),
                    row["expected_total_mb"].as_u64().unwrap(),
                    "case {id}"
                );
                assert_eq!(
                    snap.available_mb(),
                    row["expected_avail_mb"].as_u64().unwrap(),
                    "case {id}"
                );
            }
            "classify_mcp" => {
                let (kind, _) = classify_server_entry(&row["entry"]);
                assert_eq!(
                    kind.as_str(),
                    row["expected_kind"].as_str().unwrap(),
                    "case {id}"
                );
                assert_eq!(
                    kind.estimated_per_session_mb(),
                    row["expected_mb"].as_u64().unwrap(),
                    "case {id}"
                );
            }
            "evaluate_admission" => {
                let harness: HarnessKind = row["harness"].as_str().unwrap().parse().unwrap();
                let avail_mb = row["avail_mb"].as_u64().unwrap();
                let full_mcp_mb = row["full_mcp_mb"].as_u64().unwrap();
                let slim_mcp_mb = row["slim_mcp_mb"].as_u64().unwrap();
                let has_npx = row["has_npx"].as_bool().unwrap();

                let configured = if has_npx {
                    vec![ConfiguredMcpServer {
                        name: "cloudflare".into(),
                        loaded_in_cli: true,
                        kind: McpServerKind::NpxWrapper,
                        estimated_per_session_mb: 140,
                        target: "npm exec @cloudflare/mcp-server-cloudflare".into(),
                        risk: "high_parallel_multiplier".into(),
                    }]
                } else {
                    Vec::new()
                };
                let loaded_dirs = configured.iter().map(|c| c.name.clone()).collect();
                let mcp_report = McpAuditReport {
                    summary: McpAuditSummary {
                        configured_servers: configured.len(),
                        loaded_cli_dirs: if has_npx { 1 } else { 0 },
                        live_processes: 0,
                        total_rss_mb: 0.0,
                        full_session_mcp_mb: full_mcp_mb,
                        slim_session_mcp_mb: slim_mcp_mb,
                        warning_count: 0,
                        has_warnings: false,
                    },
                    config: McpConfigReport {
                        config_path: PathBuf::from("mcp_config.json"),
                        mcp_dir: PathBuf::from("mcp"),
                        configured,
                        loaded_dirs,
                        extra_loaded_dirs: Vec::new(),
                    },
                    live_processes: Vec::new(),
                    advisories: Vec::new(),
                };

                let mem = HostMemorySnapshot {
                    total_kb: 7623 * 1024,
                    free_kb: 512 * 1024,
                    available_kb: avail_mb * 1024,
                    swap_total_kb: 0,
                    swap_free_kb: 0,
                };
                let peers: Vec<NodeSnapshot> = row["peers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| NodeSnapshot {
                        node_id: p["node_id"].as_str().unwrap().to_string(),
                        hostname: p["node_id"].as_str().unwrap().to_string(),
                        magic_dns: "peer.tail55b8e3.ts.net".into(),
                        tailscale_ip: "100.101.211.85".into(),
                        os: "linux".into(),
                        total_ram_mb: 32000,
                        avail_ram_mb: p["avail_ram_mb"].as_u64().unwrap(),
                        active_sessions: 0,
                        max_sessions: 5,
                        status: p["status"]
                            .as_str()
                            .unwrap()
                            .parse()
                            .unwrap_or(NodeStatus::Online),
                        last_heartbeat_at: 0,
                    })
                    .collect();

                let decision = SaifGuard::evaluate(harness, &mem, &mcp_report, &peers, &cfg);
                assert_eq!(
                    decision.kind_label(),
                    row["expected_decision"].as_str().unwrap(),
                    "case {id}"
                );
                if let AdmissionDecision::OffloadRemote { target_node_id, .. } = &decision {
                    assert_eq!(
                        Some(target_node_id.as_str()),
                        row["expected_peer"].as_str(),
                        "case {id}"
                    );
                }
                if let AdmissionDecision::RejectBackpressure {
                    suggested_harness, ..
                } = &decision
                {
                    let got = suggested_harness.map(|h| h.as_str());
                    assert_eq!(got, row["expected_suggested_harness"].as_str(), "case {id}");
                }
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}

#[test]
fn replay_pty_vt100_and_inbox_suite() {
    let rows = load_jsonl("pty_vt100_replay.jsonl");
    assert!(rows.len() >= 8);

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "vt100" => {
                let cols = row["cols"].as_u64().unwrap() as u16;
                let rows_n = row["rows"].as_u64().unwrap() as u16;
                let mut buf = TerminalScreenBuffer::new(cols, rows_n);
                for chunk in row["chunks"].as_array().unwrap() {
                    buf.feed_text(chunk.as_str().unwrap());
                }
                let expected: Vec<String> = row["expected_lines"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(buf.render_lines(), expected, "case {id}");
            }
            "resize_frame" => {
                let cols = row["cols"].as_u64().unwrap() as u16;
                let rows_n = row["rows"].as_u64().unwrap() as u16;
                let frame = format_resize_frame(cols, rows_n);
                assert_eq!(frame, row["expected_frame"].as_str().unwrap(), "case {id}");
                assert_eq!(
                    parse_resize_frame(&frame),
                    Some((cols, rows_n)),
                    "case {id}"
                );
            }
            "inbox" => {
                let signals: InboxSignals =
                    serde_json::from_value(row["signals"].clone()).expect("signals");
                let got = InboxDetector::classify(&signals);
                assert_eq!(
                    got.as_str(),
                    row["expected_state"].as_str().unwrap(),
                    "case {id}"
                );
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}

#[test]
fn replay_diff_annotations_suite() {
    let rows = load_jsonl("diff_annotations.jsonl");
    assert!(rows.len() >= 6);

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "parse_diff" => {
                let parsed = parse_unified_diff(row["raw"].as_str().unwrap());
                assert_eq!(
                    parsed.files.len(),
                    row["expected_files"].as_u64().unwrap() as usize,
                    "case {id}"
                );
                assert_eq!(
                    parsed.files[0].new_path,
                    row["expected_first_path"].as_str().unwrap(),
                    "case {id}"
                );
                let hunk = &parsed.files[0].hunks[0];
                assert_eq!(
                    hunk.header,
                    row["expected_first_hunk"].as_str().unwrap(),
                    "case {id}"
                );
                let first_add = hunk
                    .lines
                    .iter()
                    .find(|l| l.kind == DiffLineKind::Add)
                    .expect("has add line");
                assert_eq!(
                    first_add.new_line,
                    Some(row["expected_add_line"].as_u64().unwrap() as u32),
                    "case {id}"
                );
            }
            "review_xml" => {
                let tid = row["thread_id"].as_str().unwrap();
                let branch = row["branch"].as_str().unwrap();
                let anns: Vec<DiffAnnotationPayload> =
                    serde_json::from_value(row["annotations"].clone()).expect("annotations");
                let xml = format_diff_review_prompt(tid, branch, &anns);
                for needle in row["must_contain"].as_array().unwrap() {
                    let s = needle.as_str().unwrap();
                    assert!(xml.contains(s), "case {id} missing '{s}' in {xml}");
                }
                for forbidden in row["must_not_contain"].as_array().unwrap() {
                    let s = forbidden.as_str().unwrap();
                    assert!(!xml.contains(s), "case {id} leaked '{s}' in {xml}");
                }
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}

#[test]
fn replay_mesh_discovery_and_scheduler_suite() {
    let rows = load_jsonl("mesh_discovery_and_scheduler.jsonl");
    assert!(rows.len() >= 10);
    let cfg = GuardConfig::default();

    for row in rows {
        let id = row["id"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "tailscale_ip" => {
                let ip: std::net::IpAddr = row["ip"].as_str().unwrap().parse().unwrap();
                assert_eq!(
                    is_tailscale_ip(ip),
                    row["expected"].as_bool().unwrap(),
                    "case {id}"
                );
            }
            "parse_topology" => {
                let raw_json = serde_json::to_string(&row["raw"]).unwrap();
                let topo = parse_tailscale_status_json(&raw_json).unwrap();
                assert_eq!(
                    topo.self_node.node_id,
                    row["expected_self_id"].as_str().unwrap(),
                    "case {id}"
                );
                assert_eq!(
                    topo.self_node.tailscale_ip,
                    row["expected_self_ip"].as_str().unwrap(),
                    "case {id}"
                );
                assert_eq!(
                    topo.self_node.magic_dns,
                    row["expected_self_dns"].as_str().unwrap(),
                    "case {id}"
                );
                let peer_ids: Vec<&str> = topo.peers.iter().map(|p| p.node_id.as_str()).collect();
                let expected_ids: Vec<&str> = row["expected_peer_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert_eq!(peer_ids, expected_ids, "case {id}");
            }
            "schedule_delegate" => {
                let harness: HarnessKind = row["harness"].as_str().unwrap().parse().unwrap();
                let mcp_est_mb = row["mcp_est_mb"].as_u64().unwrap();
                let preferred = row["preferred_node"].as_str();
                let candidates: Vec<NodeCandidate> = row["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| {
                        let node_id = c["node_id"].as_str().unwrap().to_string();
                        NodeCandidate {
                            node: NodeSnapshot {
                                node_id: node_id.clone(),
                                hostname: node_id,
                                magic_dns: "peer.tail55b8e3.ts.net".into(),
                                tailscale_ip: "100.101.211.85".into(),
                                os: "linux".into(),
                                total_ram_mb: 32_768,
                                avail_ram_mb: c["avail_ram_mb"].as_u64().unwrap(),
                                active_sessions: c["active_sessions"].as_u64().unwrap() as u32,
                                max_sessions: c["max_sessions"].as_u64().unwrap() as u32,
                                status: c["status"].as_str().unwrap().parse().unwrap(),
                                last_heartbeat_at: 100,
                            },
                            routable_profiles_for_harness: c["routable_profiles"].as_u64().unwrap()
                                as u32,
                            warm_repo: c["warm_repo"].as_bool().unwrap(),
                            mesh_addr: None,
                        }
                    })
                    .collect();
                let picked = DelegateScheduler::pick_best(
                    &candidates,
                    harness,
                    mcp_est_mb,
                    &cfg,
                    7420,
                    preferred,
                );
                assert_eq!(
                    picked.as_ref().map(|n| n.node_id.as_str()),
                    row["expected_picked"].as_str(),
                    "case {id}"
                );
            }
            other => panic!("unexpected kind {other} in {id}"),
        }
    }
}
