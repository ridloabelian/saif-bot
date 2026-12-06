use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use clap::{Args, Parser, Subcommand};

mod service;
use saif_bot_core::{
    load_or_default_config, redact_sensitive_text, resolve_home_dir, AccountState,
    ApprovalDecision, DiffAnnotationPayload, HarnessKind, InboxState, LoginProfileRecord,
    NodeSnapshot, NodeStatus, SaifBotConfig, ThreadMode, WsServerEvent,
};
use saif_bot_git::{
    collect_worktree_diff, export_clean_patch_bundle, format_diff_review_prompt, WorktreeManager,
};
use saif_bot_mesh::{
    build_node_candidates, discover_tailscale_topology, generate_cluster_secret,
    local_tailscale_bind_addr, merge_discovered_nodes, parse_tailscale_status_json, serve_mesh,
    DelegateScheduler, DelegateTaskRequest, MeshClient, MeshServerConfig, MeshState,
    MoveThreadCoordinator, MoveThreadParams, NodeIdentityKey, DEFAULT_MAX_SKEW_SECS,
};
use saif_bot_runtime::harness_probe::resolve_binary_path;
use saif_bot_runtime::{
    probe_local_binaries, read_host_memory, run_headless_agy_login, run_mcp_audit,
    run_mcp_audit_optional, AdapterEvent, AdmissionDecision, BinaryProbe, DefaultAdapterFactory,
    FallbackExecutor, FallbackHandoffEvent, HostMemorySnapshot, McpAuditReport, PtyIpcServerMsg,
    PtySessionConfig, PtySocketClient, PtySocketServer, PtySupervisor, SaifGuard,
};
use saif_bot_tui::{run_tui, TuiConnectConfig};
use saif_bot_vault::{
    apply_headless_browser_guard, classify_quota_state, parse_agy_usage_json, CandidateProfile,
    CapsuleLayout, CapsuleManager, DiffAnnotationRecord, FallbackFsm, NewThreadRecord, SecretScope,
    VaultStore,
};
use saif_bot_web::{
    serve, spawn_long_poll_loop, MeshRuntimeCreds, TelegramApprovalAdapter, TelegramConfig,
    VapidKeys, WebConfig, WebState,
};
use serde::Serialize;
use service::{
    build_tailscale_serve_plan, render_launchd_plist, render_systemd_unit, ServicePlatform,
    ServiceRenderOptions,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "saif-bot",
    version,
    about = "100% Pure-Rust Multi-Harness, Multi-Account & Tailscale Mesh Control Plane (SAIF Pilar 5)"
)]
struct Cli {
    /// Override state home directory (defaults to SAIF_BOT_HOME or ~/.saif-bot)
    #[arg(long, global = true, env = "SAIF_BOT_HOME")]
    home: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Inspect SAIF_BOT_HOME, SQLite WAL state, binaries, host RAM, and MCP footprint
    Doctor,
    /// RAM-aware admission control & MCP RSS hygiene tools (SaifGuard)
    Guard(GuardArgs),
    /// Manage isolated LoginProfile capsules, quotas, and fallback rotation
    Profile(ProfileArgs),
    /// Manage isolated git worktrees, unified diffs, annotations, and clean patch bundles
    Thread(ThreadArgs),
    /// Tailscale Mesh RPC discovery, signed ping, delegate_task, and mesh server
    Mesh(MeshArgs),
    /// Render systemd/launchd service units and configure `tailscale serve` HTTPS ingress
    Service(ServiceArgs),
    /// Run the HTTP/WebSocket control plane daemon serving the embedded WASM PWA
    Daemon(DaemonArgs),
    /// Launch the native `ratatui` SSH terminal UI
    Tui(TuiArgs),
    /// Approve a pending ApprovalBroker request from the CLI
    Approve { approval_id: String },
    /// Deny a pending ApprovalBroker request from the CLI
    Deny { approval_id: String },
    /// Manage Web Push VAPID keys
    Push(PushArgs),
}

#[derive(Debug, Args)]
struct ServiceArgs {
    #[command(subcommand)]
    command: ServiceCommand,
}

#[derive(Debug, Subcommand)]
enum ServiceCommand {
    /// Render a systemd (--user) unit or macOS launchd plist for `saif-bot daemon`
    Render {
        #[arg(long, value_enum)]
        platform: ServicePlatform,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        web_bind: Option<String>,
        #[arg(long)]
        mesh_bind: Option<String>,
        #[arg(long)]
        trust_tailscale_header: bool,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long, default_value = "com.ridlo.saif-bot")]
        label: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Emit or apply `tailscale serve --bg` HTTPS reverse-proxy commands for the Web/PWA UI
    TailscaleServe {
        #[arg(long)]
        web_bind: Option<String>,
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Args)]
struct DaemonArgs {
    #[arg(long)]
    bind: Option<String>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    trust_tailscale_header: bool,
    #[arg(long)]
    allow_non_loopback: bool,
    /// Optional bind address (`100.x.x.x:7420`) to run the Tailscale Mesh RPC listener in parallel
    #[arg(long)]
    mesh_bind: Option<String>,
    /// Override cluster HMAC secret (`SAIF_BOT_MESH_SECRET`) for Mesh RPC
    #[arg(long)]
    mesh_secret: Option<String>,
    /// Override local node ID for Mesh RPC registration
    #[arg(long)]
    node_id: Option<String>,
    /// Allow loopback bind on `--mesh-bind` (intended only for integration testing)
    #[arg(long)]
    allow_loopback_mesh: bool,
}

#[derive(Debug, Args)]
struct MeshArgs {
    #[command(subcommand)]
    command: MeshCommand,
}

#[derive(Debug, Subcommand)]
enum MeshCommand {
    /// Discover Tailscale tailnet peers via `tailscale status --json` and sync SQLite `nodes`
    Status {
        #[arg(long)]
        from_json: Option<PathBuf>,
    },
    /// Generate cluster HMAC secret + Ed25519 node identity key into `~/.saif-bot/.env` (0600)
    InitKeys {
        #[arg(long)]
        rotate: bool,
    },
    /// Send a signed Mesh ping to a peer (`100.x.x.x:7420`) and record its live RAM & session load
    Ping {
        target_addr: String,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        secret: Option<String>,
    },
    /// Run the signed Tailscale Mesh RPC listener (`100.x.x.x:7420`)
    Serve {
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long)]
        allow_loopback: bool,
        #[arg(long, default_value_t = 4)]
        max_sessions: u32,
        #[arg(long = "repo-root")]
        warm_repos: Vec<PathBuf>,
    },
    /// Delegate a coding subtask to the highest-headroom mesh peer (or `--target auto`)
    Delegate {
        #[arg(long, default_value = "auto")]
        target: String,
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "agy")]
        harness: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        secret: Option<String>,
    },
}

#[derive(Debug, Args)]
struct TuiArgs {
    #[arg(long)]
    ws_url: Option<String>,
    #[arg(long)]
    token: Option<String>,
}

#[derive(Debug, Args)]
struct PushArgs {
    #[command(subcommand)]
    command: PushCommand,
}

#[derive(Debug, Subcommand)]
enum PushCommand {
    /// Generate a P-256 VAPID keypair and store it in ~/.saif-bot/.env (0600)
    GenerateVapid {
        #[arg(long, default_value = "mailto:admin@ridlo.id")]
        subject: String,
    },
}

#[derive(Debug, Args)]
struct GuardArgs {
    #[command(subcommand)]
    command: GuardCommand,
}

#[derive(Debug, Subcommand)]
enum GuardCommand {
    /// Evaluate local RAM & MCP admission decision for a harness spawn
    Ram {
        #[arg(long, default_value = "agy")]
        harness: String,
    },
    /// Audit configured and live MCP processes (native pure-Rust mcp_audit parity)
    McpAudit {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        mcp_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 250.0)]
        warn_mb: f64,
        #[arg(long, default_value_t = 10)]
        warn_procs: usize,
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Debug, Args)]
struct ProfileArgs {
    #[command(subcommand)]
    command: ProfileCommand,
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// Provision an isolated LoginProfile capsule and register it in SQLite WAL
    Add {
        id: String,
        #[arg(long)]
        harness: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long, default_value = "local")]
        node_id: String,
        #[arg(long, default_value_t = 100)]
        priority: i32,
        #[arg(long, default_value_t = 1)]
        max_concurrent: u32,
        #[arg(long)]
        shared_gemini_config: Option<PathBuf>,
    },
    /// List configured LoginProfiles with lease, auth marker, and quota state
    List,
    /// Poll `agy usage --json` (or load a snapshot file) and update capsule quota state
    Usage {
        id: String,
        #[arg(long)]
        from_json: Option<PathBuf>,
    },
    /// Park a LoginProfile into cooldown for N seconds
    Park {
        id: String,
        #[arg(long)]
        seconds: u64,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Restore a LoginProfile to Active state and clear its cooldown
    Activate { id: String },
    /// Recover expired cooldowns and pick the next eligible fallback candidate
    Next {
        #[arg(long)]
        exclude: Option<String>,
    },
    /// Run headless `agy acp --login` with `BROWSER=true` and print captured OAuth URL
    Login {
        id: String,
        #[arg(long, default_value_t = 90)]
        timeout_secs: u64,
    },
}

#[derive(Debug, Args)]
struct ThreadArgs {
    #[command(subcommand)]
    command: ThreadCommand,
}

#[derive(Debug, Subcommand)]
enum ThreadCommand {
    /// Provision an isolated git worktree + port range and register a thread in SQLite WAL
    New(ThreadNewArgs),
    /// List managed threads with Inbox state, harness, profile, port, and branch
    List,
    /// Inspect unified git diff inside a thread's isolated worktree
    Diff { thread_id: String },
    /// Attach a line-anchored review annotation onto a thread's worktree diff
    Annotate(ThreadAnnotateArgs),
    /// Render `<diff_review>` prompt XML from draft annotations
    ReviewPrompt { thread_id: String },
    /// Export a clean `< 50 MiB` migration `.tar.gz` patch bundle excluding `.env*` & secrets
    ExportPatch {
        thread_id: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Atomically move a thread and clean git patch bundle (`< 50 MiB`) to another Tailscale node
    Move(ThreadMoveArgs),
    /// Send a prompt (and optional draft diff annotations) to a thread via FallbackExecutor
    Send(ThreadSendArgs),
    /// Attach interactively to a thread's persistent PTY Unix socket (`Ctrl+]` to detach)
    Attach(ThreadAttachArgs),
    /// Mark a thread Idle and optionally prune its worktree/branch
    Stop {
        thread_id: String,
        #[arg(long)]
        prune_worktree: bool,
        #[arg(long)]
        delete_branch: bool,
    },
}

#[derive(Debug, Args)]
struct ThreadSendArgs {
    thread_id: String,
    #[arg(long)]
    prompt: Option<String>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    include_annotations: bool,
    #[arg(long, default_value_t = 4)]
    max_hops: usize,
}

#[derive(Debug, Args)]
struct ThreadAttachArgs {
    thread_id: String,
    #[arg(long)]
    spawn_shell: bool,
}

#[derive(Debug, Args)]
struct ThreadMoveArgs {
    thread_id: String,
    #[arg(long)]
    to_node: String,
    #[arg(long)]
    remote_repo: PathBuf,
    #[arg(long)]
    target_addr: Option<String>,
    #[arg(long)]
    node_id: Option<String>,
    #[arg(long)]
    secret: Option<String>,
}

#[derive(Debug, Args)]
struct ThreadNewArgs {
    repo_path: PathBuf,
    #[arg(long)]
    title: String,
    #[arg(long, default_value = "agy")]
    harness: String,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long, default_value = "local")]
    node_id: String,
}

#[derive(Debug, Args)]
struct ThreadAnnotateArgs {
    thread_id: String,
    #[arg(long)]
    file: String,
    #[arg(long)]
    hunk: String,
    #[arg(long)]
    old_line: Option<u32>,
    #[arg(long)]
    new_line: Option<u32>,
    #[arg(long, default_value = "add")]
    side: String,
    #[arg(long)]
    comment: String,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    home: PathBuf,
    db_path: PathBuf,
    journal_mode: String,
    memory: HostMemorySnapshot,
    binaries: Vec<BinaryProbe>,
    mcp_summary: saif_bot_runtime::McpAuditSummary,
    agy_admission: AdmissionDecision,
}

#[derive(Debug, Serialize)]
struct RamGuardReport {
    harness: HarnessKind,
    memory: HostMemorySnapshot,
    mcp_summary: saif_bot_runtime::McpAuditSummary,
    decision: AdmissionDecision,
}

#[derive(Debug, Serialize)]
struct ProfileListItem {
    profile_id: String,
    harness: HarnessKind,
    label: String,
    node_id: String,
    state: AccountState,
    priority_rank: i32,
    active_leases: u32,
    max_concurrent: u32,
    auth_present: bool,
    min_quota_pct: Option<f64>,
    cooldown_until: Option<i64>,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    let home = resolve_home_dir(cli.home.as_deref());
    let cfg = load_or_default_config(&home)?;
    let json = cli.json;

    match cli.command {
        TopCommand::Doctor => cmd_doctor(&home, &cfg, json),
        TopCommand::Guard(g) => match g.command {
            GuardCommand::Ram { harness } => cmd_guard_ram(&home, &cfg, &harness, json),
            GuardCommand::McpAudit {
                config,
                mcp_dir,
                warn_mb,
                warn_procs,
                strict,
            } => cmd_guard_mcp_audit(config, mcp_dir, warn_mb, warn_procs, strict, json),
        },
        TopCommand::Profile(p) => match p.command {
            ProfileCommand::Add {
                id,
                harness,
                label,
                node_id,
                priority,
                max_concurrent,
                shared_gemini_config,
            } => cmd_profile_add(
                &home,
                &cfg,
                &id,
                &harness,
                label,
                &node_id,
                priority,
                max_concurrent,
                shared_gemini_config,
                json,
            ),
            ProfileCommand::List => cmd_profile_list(&home, json),
            ProfileCommand::Usage { id, from_json } => {
                cmd_profile_usage(&home, &cfg, &id, from_json, json)
            }
            ProfileCommand::Park {
                id,
                seconds,
                reason,
            } => cmd_profile_park(&home, &id, seconds, reason, json),
            ProfileCommand::Activate { id } => cmd_profile_activate(&home, &id, json),
            ProfileCommand::Next { exclude } => {
                cmd_profile_next(&home, &cfg, exclude.as_deref(), json)
            }
            ProfileCommand::Login { id, timeout_secs } => {
                cmd_profile_login(&home, &id, timeout_secs, json)
            }
        },
        TopCommand::Thread(t) => match t.command {
            ThreadCommand::New(args) => cmd_thread_new(&home, args, json),
            ThreadCommand::List => cmd_thread_list(&home, json),
            ThreadCommand::Diff { thread_id } => cmd_thread_diff(&home, &thread_id, json),
            ThreadCommand::Annotate(args) => cmd_thread_annotate(&home, args, json),
            ThreadCommand::ReviewPrompt { thread_id } => {
                cmd_thread_review_prompt(&home, &thread_id, json)
            }
            ThreadCommand::ExportPatch { thread_id, out } => {
                cmd_thread_export_patch(&home, &thread_id, &out, json)
            }
            ThreadCommand::Move(args) => cmd_thread_move(&home, &cfg, args, json),
            ThreadCommand::Send(args) => cmd_thread_send(&home, &cfg, args, json),
            ThreadCommand::Attach(args) => cmd_thread_attach(&home, args),
            ThreadCommand::Stop {
                thread_id,
                prune_worktree,
                delete_branch,
            } => cmd_thread_stop(&home, &thread_id, prune_worktree, delete_branch, json),
        },
        TopCommand::Mesh(m) => match m.command {
            MeshCommand::Status { from_json } => cmd_mesh_status(&home, &cfg, from_json, json),
            MeshCommand::InitKeys { rotate } => cmd_mesh_init_keys(&home, rotate, json),
            MeshCommand::Ping {
                target_addr,
                node_id,
                secret,
            } => cmd_mesh_ping(&home, &target_addr, node_id, secret, json),
            MeshCommand::Serve {
                bind,
                node_id,
                secret,
                allow_loopback,
                max_sessions,
                warm_repos,
            } => cmd_mesh_serve(
                &home,
                &cfg,
                bind,
                node_id,
                secret,
                allow_loopback,
                max_sessions,
                warm_repos,
            ),
            MeshCommand::Delegate {
                target,
                repo,
                title,
                harness,
                prompt,
                profile,
                node_id,
                secret,
            } => cmd_mesh_delegate(
                &home, &cfg, &target, &repo, &title, &harness, &prompt, profile, node_id, secret,
                json,
            ),
        },
        TopCommand::Service(s) => match s.command {
            ServiceCommand::Render {
                platform,
                binary,
                web_bind,
                mesh_bind,
                trust_tailscale_header,
                node_id,
                label,
                out,
            } => cmd_service_render(
                &home,
                &cfg,
                platform,
                binary,
                web_bind,
                mesh_bind,
                trust_tailscale_header,
                node_id,
                label,
                out,
                json,
            ),
            ServiceCommand::TailscaleServe { web_bind, apply } => {
                cmd_service_tailscale_serve(&cfg, web_bind, apply, json)
            }
        },
        TopCommand::Daemon(args) => cmd_daemon(&home, &cfg, args),
        TopCommand::Tui(args) => cmd_tui(&home, args),
        TopCommand::Approve { approval_id } => {
            cmd_resolve_approval(&home, &approval_id, ApprovalDecision::Approve, json)
        }
        TopCommand::Deny { approval_id } => {
            cmd_resolve_approval(&home, &approval_id, ApprovalDecision::Deny, json)
        }
        TopCommand::Push(p) => match p.command {
            PushCommand::GenerateVapid { subject } => {
                cmd_push_generate_vapid(&home, &subject, json)
            }
        },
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

fn open_vault(home: &Path) -> Result<(PathBuf, VaultStore)> {
    let db_path = home.join("state.db");
    let store = VaultStore::open(&db_path)?;
    Ok((db_path, store))
}

fn detect_local_hostname(fallback: &str) -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| fallback.to_string())
}

fn load_mesh_credentials(
    home: &Path,
    secret_override: Option<String>,
) -> Result<(String, Option<NodeIdentityKey>)> {
    let scope = SecretScope::load_from_home(home, false, true);
    let cluster_secret = match secret_override.or_else(|| scope.get_secret("SAIF_BOT_MESH_SECRET"))
    {
        Some(s) if !s.trim().is_empty() => s,
        _ => bail!(
            "SAIF_BOT_MESH_SECRET not found (run `saif-bot mesh init-keys` or pass `--secret`)"
        ),
    };
    let node_key = scope
        .get_secret("SAIF_BOT_MESH_NODE_KEY")
        .and_then(|raw| NodeIdentityKey::from_pkcs8_b64(&raw).ok());
    Ok((cluster_secret, node_key))
}

fn ensure_node_registered(
    store: &VaultStore,
    node_id: &str,
    mem: &HostMemorySnapshot,
) -> Result<()> {
    let existing = store.list_nodes()?;
    if existing.iter().any(|n| n.node_id == node_id) {
        return Ok(());
    }
    let hostname = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| node_id.to_string());
    store.upsert_node(&NodeSnapshot {
        node_id: node_id.to_string(),
        hostname: hostname.clone(),
        magic_dns: hostname,
        tailscale_ip: "127.0.0.1".to_string(),
        os: std::env::consts::OS.to_string(),
        total_ram_mb: mem.total_mb(),
        avail_ram_mb: mem.available_mb(),
        active_sessions: 0,
        max_sessions: 4,
        status: NodeStatus::Online,
        last_heartbeat_at: Utc::now().timestamp(),
    })?;
    Ok(())
}

fn cmd_doctor(home: &Path, cfg: &SaifBotConfig, json: bool) -> Result<ExitCode> {
    let (db_path, store) = open_vault(home)?;
    let journal_mode = store.journal_mode()?;
    let memory = read_host_memory()?;
    let binaries = probe_local_binaries();
    let (def_cfg, def_mcp) = default_mcp_paths();
    let mcp_report = run_mcp_audit_optional(
        &def_cfg,
        &def_mcp,
        cfg.guard.mcp_warn_mb,
        cfg.guard.mcp_warn_procs,
    )?;
    let peers = store.list_nodes()?;
    let agy_admission =
        SaifGuard::evaluate(HarnessKind::Agy, &memory, &mcp_report, &peers, &cfg.guard);

    let report = DoctorReport {
        home: home.to_path_buf(),
        db_path,
        journal_mode,
        memory,
        binaries,
        mcp_summary: mcp_report.summary,
        agy_admission,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("saif-bot doctor");
        println!("  Home:         {}", report.home.display());
        println!(
            "  SQLite DB:    {} (journal={})",
            report.db_path.display(),
            report.journal_mode
        );
        println!(
            "  Host RAM:     {} MiB available / {} MiB total (swap free {} MiB)",
            report.memory.available_mb(),
            report.memory.total_mb(),
            report.memory.swap_free_mb()
        );
        println!(
            "  MCP Hygiene:  {} live procs ({:.1} MiB RSS), est/sess {} MiB full / {} MiB slim",
            report.mcp_summary.live_processes,
            report.mcp_summary.total_rss_mb,
            report.mcp_summary.full_session_mcp_mb,
            report.mcp_summary.slim_session_mcp_mb
        );
        println!("  Binaries:");
        for b in &report.binaries {
            let status = if b.found {
                b.version.as_deref().unwrap_or("found")
            } else {
                "missing"
            };
            println!(
                "    - {:9} {:30} {}",
                b.name,
                status,
                b.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
        }
        println!("  Agy Guard:    {:?}", report.agy_admission);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_guard_ram(
    home: &Path,
    cfg: &SaifBotConfig,
    harness_raw: &str,
    json: bool,
) -> Result<ExitCode> {
    let harness: HarnessKind = harness_raw.parse()?;
    let memory = read_host_memory()?;
    let (def_cfg, def_mcp) = default_mcp_paths();
    let mcp_report = run_mcp_audit_optional(
        &def_cfg,
        &def_mcp,
        cfg.guard.mcp_warn_mb,
        cfg.guard.mcp_warn_procs,
    )?;
    let peers = if home.join("state.db").is_file() {
        let (_, store) = open_vault(home)?;
        store
            .list_nodes()?
            .into_iter()
            .filter(|n| n.node_id != "local")
            .collect()
    } else {
        Vec::new()
    };
    let decision = SaifGuard::evaluate(harness, &memory, &mcp_report, &peers, &cfg.guard);
    let report = RamGuardReport {
        harness,
        memory,
        mcp_summary: mcp_report.summary,
        decision,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("SaifGuard Admission ({}):", report.harness);
        println!(
            "  MemAvailable: {} MiB / {} MiB",
            report.memory.available_mb(),
            report.memory.total_mb()
        );
        println!(
            "  MCP Est/Sess: {} MiB full, {} MiB slim ({} live procs, {:.1} MiB RSS)",
            report.mcp_summary.full_session_mcp_mb,
            report.mcp_summary.slim_session_mcp_mb,
            report.mcp_summary.live_processes,
            report.mcp_summary.total_rss_mb
        );
        println!("  Decision:     {:?}", report.decision);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_guard_mcp_audit(
    config: Option<PathBuf>,
    mcp_dir: Option<PathBuf>,
    warn_mb: f64,
    warn_procs: usize,
    strict: bool,
    json: bool,
) -> Result<ExitCode> {
    let (def_cfg, def_mcp) = default_mcp_paths();
    let report = match config {
        Some(cfg_path) => {
            run_mcp_audit(&cfg_path, &mcp_dir.unwrap_or(def_mcp), warn_mb, warn_procs)?
        }
        None => run_mcp_audit_optional(&def_cfg, &mcp_dir.unwrap_or(def_mcp), warn_mb, warn_procs)?,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_mcp_audit_text(&report);
    }

    if strict && report.summary.has_warnings {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_mcp_audit_text(report: &McpAuditReport) {
    println!("=== MCP CONFIG & CLI LOAD STATUS ===");
    println!(
        "{:<24} {:<18} {:<16} Est/Sess",
        "Server", "Kind", "Headless CLI"
    );
    println!("{}", "-".repeat(72));
    for item in &report.config.configured {
        let cli_state = if item.loaded_in_cli {
            "loaded"
        } else {
            "inactive/unauth"
        };
        println!(
            "{:<24} {:<18} {:<16} ~{} MB",
            item.name,
            item.kind.as_str(),
            cli_state,
            item.estimated_per_session_mb
        );
    }
    if !report.config.extra_loaded_dirs.is_empty() {
        println!(
            "Extra loaded MCP dirs (outside mcp_config.json): {}",
            report.config.extra_loaded_dirs.join(", ")
        );
    }
    println!();
    println!(
        "=== LIVE MCP PROCESSES ({} procs, {:.1} MB RSS total) ===",
        report.summary.live_processes, report.summary.total_rss_mb
    );
    if report.live_processes.is_empty() {
        println!("(no matching live MCP processes detected)");
    } else {
        println!("{:>8} {:>8} {:>8}  Command", "PID", "PPID", "RSS(MB)");
        for p in &report.live_processes {
            println!("{:>8} {:>8} {:>8.1}  {}", p.pid, p.ppid, p.rss_mb, p.cmd);
        }
    }
    println!();
    println!("=== ADVISORIES ===");
    if report.advisories.is_empty() {
        println!("[OK] No MCP hygiene or RAM warnings.");
    } else {
        for adv in &report.advisories {
            println!(
                "[{}] ({}) {}",
                adv.severity.to_ascii_uppercase(),
                adv.code,
                adv.message
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_profile_add(
    home: &Path,
    cfg: &SaifBotConfig,
    id: &str,
    harness_raw: &str,
    label: Option<String>,
    node_id: &str,
    priority: i32,
    max_concurrent: u32,
    shared_gemini_config: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let harness: HarnessKind = harness_raw.parse()?;
    let (_, store) = open_vault(home)?;
    let mem = read_host_memory()?;
    ensure_node_registered(&store, node_id, &mem)?;

    let existing_on_node = store
        .list_profiles()?
        .into_iter()
        .filter(|p| p.node_id == node_id && p.profile_id != id)
        .count();
    if existing_on_node >= cfg.fallback.max_capsules_per_node {
        bail!(
            "node '{node_id}' already has {} capsules (fair-use cap max_capsules_per_node={})",
            existing_on_node,
            cfg.fallback.max_capsules_per_node
        );
    }

    let shared_cfg = shared_gemini_config.or_else(|| cfg.shared_gemini_config.clone());
    let layout = CapsuleManager::provision(home, id, harness, shared_cfg.as_deref())?;
    let record = LoginProfileRecord {
        profile_id: id.to_string(),
        harness,
        label: label.unwrap_or_else(|| id.to_string()),
        node_id: node_id.to_string(),
        capsule_dir: layout.root_dir.to_string_lossy().into_owned(),
        priority_rank: priority,
        max_concurrent: max_concurrent.max(1),
        active_leases: 0,
        state: AccountState::Active,
        cooldown_until: None,
        last_error: None,
        updated_at: Utc::now().timestamp(),
    };
    store.upsert_profile(&record)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profile": record,
                "layout": layout,
            }))?
        );
    } else {
        println!(
            "Provisioned capsule '{}' (harness={}, node={}, dir={})",
            record.profile_id, record.harness, record.node_id, record.capsule_dir
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_list(home: &Path, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let profiles = store.list_profiles()?;
    let mut items = Vec::with_capacity(profiles.len());

    for p in profiles {
        let layout =
            CapsuleManager::layout_for(Path::new(&p.capsule_dir), &p.profile_id, p.harness);
        let buckets = store.latest_quota_for_profile(&p.profile_id)?;
        let min_quota_pct = buckets
            .iter()
            .map(|b| (b.remaining_fraction * 1000.0).round() / 10.0)
            .reduce(f64::min);

        items.push(ProfileListItem {
            profile_id: p.profile_id,
            harness: p.harness,
            label: p.label,
            node_id: p.node_id,
            state: p.state,
            priority_rank: p.priority_rank,
            active_leases: p.active_leases,
            max_concurrent: p.max_concurrent,
            auth_present: layout.auth_present(),
            min_quota_pct,
            cooldown_until: p.cooldown_until,
        });
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else if items.is_empty() {
        println!("(no LoginProfiles provisioned under {})", home.display());
    } else {
        println!(
            "{:<16} {:<9} {:<16} {:<7} {:<6} {:<8} Node",
            "Profile", "Harness", "State", "Leases", "Auth", "MinQuota"
        );
        println!("{}", "-".repeat(74));
        for it in &items {
            let quota_str = it
                .min_quota_pct
                .map(|q| format!("{q:.1}%"))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<16} {:<9} {:<16} {}/{:<5} {:<6} {:<8} {}",
                it.profile_id,
                it.harness.as_str(),
                it.state.as_str(),
                it.active_leases,
                it.max_concurrent,
                if it.auth_present { "yes" } else { "no" },
                quota_str,
                it.node_id
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_usage(
    home: &Path,
    cfg: &SaifBotConfig,
    id: &str,
    from_json: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let (_, mut store) = open_vault(home)?;
    let profile = store
        .get_profile(id)?
        .with_context(|| format!("profile '{id}' not found"))?;
    if profile.harness != HarnessKind::Agy {
        bail!(
            "profile '{}' uses harness '{}' (quota JSON polling currently applies to 'agy')",
            profile.profile_id,
            profile.harness
        );
    }

    let raw_json = match from_json {
        Some(path) => fs::read_to_string(&path)
            .with_context(|| format!("failed reading quota JSON file {}", path.display()))?,
        None => {
            let agy_bin = resolve_binary_path("agy")
                .context("`agy` binary not found in PATH or ~/.local/bin")?;
            let layout = CapsuleLayout {
                profile_id: profile.profile_id.clone(),
                harness: profile.harness,
                root_dir: PathBuf::from(&profile.capsule_dir),
                gemini_dir: Some(PathBuf::from(&profile.capsule_dir).join("gemini")),
                app_data_dir: Some(
                    PathBuf::from(&profile.capsule_dir)
                        .join("gemini")
                        .join("antigravity-cli"),
                ),
                home_wrapper_dir: Some(PathBuf::from(&profile.capsule_dir).join("home")),
                harness_state_dir: PathBuf::from(&profile.capsule_dir)
                    .join("gemini")
                    .join("antigravity-cli"),
            };
            let scope = SecretScope::load_from_home(home, false, true);
            let child_env = layout.harness_env(&scope, home);
            let out = Command::new(&agy_bin)
                .args(["usage", "--json"])
                .env_clear()
                .envs(&child_env)
                .output()
                .with_context(|| format!("failed spawning {}", agy_bin.display()))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "`agy usage --json` failed ({}): {}",
                    out.status,
                    stderr.trim()
                );
            }
            String::from_utf8(out.stdout).context("non-UTF8 output from `agy usage --json`")?
        }
    };

    let report = parse_agy_usage_json(&raw_json)?;
    let now = Utc::now().timestamp();
    store.record_quota_snapshots(id, &report.buckets, now)?;
    let next_state = classify_quota_state(&report, cfg.fallback.soft_limit_fraction);
    store.update_profile_state(id, next_state, None, None, now)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profile_id": id,
                "state": next_state,
                "report": report,
            }))?
        );
    } else {
        println!("Quota for '{}' -> state: {}", id, next_state);
        for b in &report.buckets {
            println!(
                "  - {:<16} {:<6} {:>5.1}%  reset={}",
                b.bucket_id,
                b.window_label,
                b.remaining_fraction * 100.0,
                b.reset_time.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_park(
    home: &Path,
    id: &str,
    seconds: u64,
    reason: Option<String>,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    if store.get_profile(id)?.is_none() {
        bail!("profile '{id}' not found");
    }
    let now = Utc::now().timestamp();
    let until = now.saturating_add(i64::try_from(seconds).unwrap_or(3600));
    let reason_str = reason.unwrap_or_else(|| "manual_park".to_string());
    store.update_profile_state(
        id,
        AccountState::ParkedCooldown,
        Some(until),
        Some(&reason_str),
        now,
    )?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profile_id": id,
                "state": AccountState::ParkedCooldown,
                "cooldown_until": until,
                "reason": reason_str,
            }))?
        );
    } else {
        println!("Parked '{id}' until epoch {until} ({reason_str})");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_activate(home: &Path, id: &str, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    if store.get_profile(id)?.is_none() {
        bail!("profile '{id}' not found");
    }
    let now = Utc::now().timestamp();
    store.update_profile_state(id, AccountState::Active, None, None, now)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profile_id": id,
                "state": AccountState::Active,
            }))?
        );
    } else {
        println!("Activated '{id}'");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_next(
    home: &Path,
    cfg: &SaifBotConfig,
    exclude: Option<&str>,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let now = Utc::now().timestamp();
    let mut records = store.list_profiles()?;
    let recovered = FallbackFsm::recover_cooldowns(&mut records, now);
    for id in &recovered {
        store.update_profile_state(id, AccountState::Active, None, None, now)?;
    }

    let mut candidates = Vec::with_capacity(records.len());
    for rec in records {
        let buckets = store.latest_quota_for_profile(&rec.profile_id)?;
        let min_q = buckets
            .iter()
            .map(|b| b.remaining_fraction)
            .reduce(f64::min);
        candidates.push(CandidateProfile {
            record: rec,
            min_quota_fraction: min_q,
        });
    }

    let selected = FallbackFsm::select_next(&candidates, exclude, &cfg.fallback, now)
        .map(|c| c.record.clone());

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "recovered_from_cooldown": recovered,
                "selected": selected,
            }))?
        );
    } else {
        if !recovered.is_empty() {
            println!("Recovered from cooldown: {}", recovered.join(", "));
        }
        match selected {
            Some(sel) => println!(
                "Selected next profile: {} (harness={}, state={}, priority={})",
                sel.profile_id, sel.harness, sel.state, sel.priority_rank
            ),
            None => println!("(no eligible fallback profile)"),
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_profile_login(home: &Path, id: &str, timeout_secs: u64, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let profile = store
        .get_profile(id)?
        .with_context(|| format!("profile '{id}' not found"))?;
    if profile.harness != HarnessKind::Agy {
        bail!(
            "profile '{}' uses harness '{}' (`profile login` currently drives headless `agy acp --login`)",
            profile.profile_id,
            profile.harness
        );
    }

    let agy_bin =
        resolve_binary_path("agy").context("`agy` binary not found in PATH or ~/.local/bin")?;
    let layout = CapsuleManager::layout_for(
        Path::new(&profile.capsule_dir),
        &profile.profile_id,
        profile.harness,
    );
    let scope = SecretScope::load_from_home(home, false, true);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let (url_tx, mut url_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let printer = if !json {
            Some(tokio::spawn(async move {
                while let Some(url) = url_rx.recv().await {
                    eprintln!("Open OAuth URL in browser: {url}");
                }
            }))
        } else {
            None
        };
        let res = run_headless_agy_login(
            &agy_bin,
            &layout,
            &scope,
            home,
            Duration::from_secs(timeout_secs.max(1)),
            if json { None } else { Some(url_tx) },
        )
        .await;
        if let Some(p) = printer {
            let _ = p.await;
        }
        res
    })?;

    if result.completed && layout.auth_present() {
        store.update_profile_state(id, AccountState::Active, None, None, Utc::now().timestamp())?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "Login run for '{}': completed={} timed_out={} auth_present={}",
            result.profile_id,
            result.completed,
            result.timed_out,
            layout.auth_present()
        );
        if let Some(url) = &result.auth_url {
            println!("OAuth URL: {url}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_new(home: &Path, args: ThreadNewArgs, json: bool) -> Result<ExitCode> {
    let harness: HarnessKind = args.harness.parse()?;
    let (_, store) = open_vault(home)?;
    let mem = read_host_memory()?;
    ensure_node_registered(&store, &args.node_id, &mem)?;

    if let Some(pid) = &args.profile {
        if store.get_profile(pid)?.is_none() {
            bail!("profile '{pid}' not found");
        }
    }

    let thread_id = format!("thr-{}", &Uuid::new_v4().to_string()[..12]);
    let used_ports = store.allocated_ports()?;
    let lease = WorktreeManager::create_worktree(
        home,
        &args.repo_path,
        &thread_id,
        &args.title,
        &used_ports,
    )?;

    let now = Utc::now().timestamp();
    let repo_root_str = lease.repo_root.to_string_lossy().into_owned();
    let wt_str = lease.worktree_path.to_string_lossy().into_owned();
    store.create_thread(NewThreadRecord {
        thread_id: &thread_id,
        title: &args.title,
        repo_root: &repo_root_str,
        worktree_path: &wt_str,
        branch_name: &lease.branch_name,
        base_commit_sha: &lease.base_commit_sha,
        allocated_port: Some(lease.port_base),
        owner_node_id: &args.node_id,
        active_profile_id: args.profile.as_deref(),
        harness,
        inbox_state: InboxState::Idle,
        mode_preference: ThreadMode::Chat,
        pty_socket_path: None,
        created_at: now,
    })?;

    let created = store
        .get_thread(&thread_id)?
        .context("thread disappeared immediately after insert")?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "thread": created,
                "env_file": lease.env_file_path,
                "port_span": lease.port_span,
            }))?
        );
    } else {
        println!(
            "Created thread '{}' on branch '{}' (port_base={}, worktree={})",
            created.thread_id, created.branch_name, lease.port_base, created.worktree_path
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_list(home: &Path, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let threads = store.list_threads()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&threads)?);
    } else if threads.is_empty() {
        println!("(no threads registered under {})", home.display());
    } else {
        println!(
            "{:<18} {:<10} {:<9} {:<14} {:<6} Branch",
            "Thread", "Inbox", "Harness", "Profile", "Port"
        );
        println!("{}", "-".repeat(80));
        for t in &threads {
            let prof = t.active_profile_id.as_deref().unwrap_or("-");
            let port = t
                .allocated_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<18} {:<10} {:<9} {:<14} {:<6} {}",
                t.thread_id,
                t.inbox_state.as_str(),
                t.harness.as_str(),
                prof,
                port,
                t.branch_name
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_diff(home: &Path, thread_id: &str, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(thread_id)?
        .with_context(|| format!("thread '{thread_id}' not found"))?;
    let (raw, parsed) = collect_worktree_diff(Path::new(&thread.worktree_path))?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "thread_id": thread.thread_id,
                "branch": thread.branch_name,
                "diff": parsed,
            }))?
        );
    } else if raw.trim().is_empty() {
        println!("(clean worktree: no diff against HEAD)");
    } else {
        print!("{raw}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_annotate(home: &Path, args: ThreadAnnotateArgs, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(&args.thread_id)?
        .with_context(|| format!("thread '{}' not found", args.thread_id))?;

    let ann = DiffAnnotationRecord {
        annotation_id: format!("ann-{}", &Uuid::new_v4().to_string()[..12]),
        thread_id: args.thread_id.clone(),
        file_path: args.file.clone(),
        hunk_header: args.hunk.clone(),
        old_line: args.old_line,
        new_line: args.new_line,
        line_side: args.side.clone(),
        comment: args.comment.clone(),
        dispatched_turn_id: None,
        status: "draft".to_string(),
        created_at: Utc::now().timestamp(),
    };
    store.add_diff_annotation(&ann)?;

    let payload = DiffAnnotationPayload {
        file_path: ann.file_path.clone(),
        hunk_header: ann.hunk_header.clone(),
        old_line: ann.old_line,
        new_line: ann.new_line,
        comment: ann.comment.clone(),
    };
    let xml = format_diff_review_prompt(&thread.thread_id, &thread.branch_name, &[payload]);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "annotation": ann,
                "preview_xml": xml,
            }))?
        );
    } else {
        println!("Added diff annotation '{}':\n{}", ann.annotation_id, xml);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_review_prompt(home: &Path, thread_id: &str, json: bool) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(thread_id)?
        .with_context(|| format!("thread '{thread_id}' not found"))?;
    let drafts = store.list_diff_annotations(thread_id, Some("draft"))?;
    let payloads: Vec<DiffAnnotationPayload> = drafts
        .iter()
        .map(|d| DiffAnnotationPayload {
            file_path: d.file_path.clone(),
            hunk_header: d.hunk_header.clone(),
            old_line: d.old_line,
            new_line: d.new_line,
            comment: d.comment.clone(),
        })
        .collect();
    let xml = format_diff_review_prompt(&thread.thread_id, &thread.branch_name, &payloads);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "thread_id": thread.thread_id,
                "draft_count": payloads.len(),
                "prompt": xml,
            }))?
        );
    } else {
        println!("{xml}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_export_patch(
    home: &Path,
    thread_id: &str,
    out_path: &Path,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(thread_id)?
        .with_context(|| format!("thread '{thread_id}' not found"))?;
    let annotations = store.list_diff_annotations(thread_id, None)?;
    let snapshot_json = serde_json::to_string_pretty(&serde_json::json!({
        "thread": thread,
        "annotations": annotations,
    }))?;

    let meta = export_clean_patch_bundle(
        Path::new(&thread.worktree_path),
        &thread.thread_id,
        &snapshot_json,
        out_path,
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!(
            "Exported migration bundle '{}' ({} bytes, sha256={})",
            out_path.display(),
            meta.bundle_bytes,
            meta.patch_sha256
        );
        println!(
            "  included: {} | blocked: {}",
            meta.included_files.len(),
            meta.blocked_files.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_stop(
    home: &Path,
    thread_id: &str,
    prune_worktree: bool,
    delete_branch: bool,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(thread_id)?
        .with_context(|| format!("thread '{thread_id}' not found"))?;
    store.update_thread_state(
        thread_id,
        InboxState::Idle,
        None,
        None,
        None,
        Utc::now().timestamp(),
    )?;

    if prune_worktree {
        WorktreeManager::prune_worktree(
            Path::new(&thread.repo_root),
            Path::new(&thread.worktree_path),
            &thread.branch_name,
            delete_branch,
        )?;
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "thread_id": thread_id,
                "inbox_state": InboxState::Idle,
                "worktree_pruned": prune_worktree,
                "branch_deleted": prune_worktree && delete_branch,
            }))?
        );
    } else {
        println!("Stopped thread '{}' (pruned={})", thread_id, prune_worktree);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_push_generate_vapid(home: &Path, subject: &str, json: bool) -> Result<ExitCode> {
    let keys = VapidKeys::generate(subject)?;
    SecretScope::write_secret_to_env(home, "SAIF_BOT_VAPID_PUBLIC", &keys.public_key_b64url)?;
    SecretScope::write_secret_to_env(home, "SAIF_BOT_VAPID_PRIVATE", &keys.private_pkcs8_b64url)?;
    SecretScope::write_secret_to_env(home, "SAIF_BOT_VAPID_SUBJECT", &keys.subject)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "public_key": keys.public_key_b64url,
                "subject": keys.subject,
                "env_file": home.join(".env"),
            }))?
        );
    } else {
        println!(
            "Generated P-256 VAPID keys in {} (0600)\nPublic key: {}",
            home.join(".env").display(),
            keys.public_key_b64url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_resolve_approval(
    home: &Path,
    approval_id: &str,
    decision: ApprovalDecision,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let now = Utc::now().timestamp();
    let _ = store.expire_pending_approvals(now)?;
    let next_status = match decision {
        ApprovalDecision::Approve => "approved",
        ApprovalDecision::Deny => "denied",
    };
    let changed = store.resolve_approval_request(approval_id, next_status, "cli", now)?;
    if changed == 0 {
        match store.get_approval_request(approval_id)? {
            None => bail!("approval '{approval_id}' not found"),
            Some(existing) => bail!(
                "approval '{}' is already resolved with status '{}'",
                existing.approval_id,
                existing.status
            ),
        }
    }
    let updated = store
        .get_approval_request(approval_id)?
        .context("approval disappeared after resolve")?;

    if json {
        println!("{}", serde_json::to_string_pretty(&updated)?);
    } else {
        println!(
            "Resolved '{}' -> {} (via cli)",
            updated.approval_id, updated.status
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_daemon(home: &Path, cfg: &SaifBotConfig, args: DaemonArgs) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let scope = SecretScope::load_from_home(home, false, true);

    let auth_token = match args
        .token
        .or_else(|| scope.get_secret("SAIF_BOT_AUTH_TOKEN"))
    {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            let generated = Uuid::new_v4().to_string();
            SecretScope::write_secret_to_env(home, "SAIF_BOT_AUTH_TOKEN", &generated)?;
            generated
        }
    };

    let local_node_id = args
        .node_id
        .clone()
        .unwrap_or_else(|| detect_local_hostname("local").to_ascii_lowercase());

    let mesh_creds = args
        .mesh_secret
        .clone()
        .or_else(|| scope.get_secret("SAIF_BOT_MESH_SECRET"))
        .filter(|s| !s.trim().is_empty())
        .map(|cluster_secret| MeshRuntimeCreds {
            node_id: local_node_id.clone(),
            cluster_secret,
            node_key_pkcs8_b64: scope.get_secret("SAIF_BOT_MESH_NODE_KEY"),
        });

    let mesh_spec = match args.mesh_bind.clone() {
        Some(mesh_bind) => {
            let cluster_secret = args
                .mesh_secret
                .clone()
                .or_else(|| scope.get_secret("SAIF_BOT_MESH_SECRET"))
                .context(
                    "`--mesh-bind` requires `--mesh-secret` or SAIF_BOT_MESH_SECRET in ~/.saif-bot/.env",
                )?;
            Some((
                mesh_bind,
                cluster_secret,
                local_node_id.clone(),
                args.allow_loopback_mesh,
            ))
        }
        None => None,
    };

    let vapid_keys = match (
        scope.get_secret("SAIF_BOT_VAPID_PUBLIC"),
        scope.get_secret("SAIF_BOT_VAPID_PRIVATE"),
    ) {
        (Some(pub_k), Some(priv_k)) => {
            let subj = scope
                .get_secret("SAIF_BOT_VAPID_SUBJECT")
                .unwrap_or_else(|| "mailto:admin@ridlo.id".to_string());
            VapidKeys::from_encoded(pub_k, priv_k, subj).ok()
        }
        _ => None,
    };

    let telegram = match (
        scope.get_secret("TELEGRAM_BOT_TOKEN"),
        scope.get_secret("TELEGRAM_ALLOWED_CHAT_IDS"),
    ) {
        (Some(tok), Some(ids_raw)) => {
            let ids: Vec<i64> = ids_raw
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
            if ids.is_empty() {
                None
            } else {
                Some(TelegramConfig::new(tok, ids))
            }
        }
        _ => None,
    };

    let bind_addr = args.bind.unwrap_or_else(|| cfg.web_bind_addr.clone());
    let web_cfg = WebConfig {
        bind_addr: bind_addr.clone(),
        auth_token: auth_token.clone(),
        trust_tailscale_header: args.trust_tailscale_header,
        allow_non_loopback: args.allow_non_loopback,
        vapid_keys,
        telegram: telegram.clone(),
        memory_override_for_tests: None,
    };

    let store_arc = Arc::new(Mutex::new(store));
    let mut state = WebState::new(
        home.to_path_buf(),
        cfg.clone(),
        web_cfg.clone(),
        Arc::clone(&store_arc),
    );
    if let Some(creds) = mesh_creds {
        state = state.with_mesh_credentials(creds);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let cfg_for_mesh = cfg.clone();
    let cfg_for_hk = cfg.clone();
    let home_for_mesh = home.to_path_buf();
    let store_for_mesh = Arc::clone(&store_arc);
    let store_for_hk = Arc::clone(&store_arc);
    let events_for_mesh = state.events_tx.clone();
    let events_for_hk = state.events_tx.clone();
    rt.block_on(async move {
        let cancel = CancellationToken::new();
        let mesh_handle =
            if let Some((mesh_bind, cluster_secret, mesh_node_id, allow_loopback_mesh)) = mesh_spec
            {
                let mesh_cfg = MeshServerConfig {
                    node_id: mesh_node_id.clone(),
                    hostname: detect_local_hostname(&mesh_node_id),
                    bind_addr: mesh_bind.clone(),
                    cluster_secret,
                    allow_loopback_for_tests: allow_loopback_mesh,
                    max_sessions: 4,
                    max_skew_secs: DEFAULT_MAX_SKEW_SECS,
                    ..Default::default()
                };
                let mesh_state =
                    MeshState::new(home_for_mesh, cfg_for_mesh, mesh_cfg, store_for_mesh)
                        .with_events_tx(events_for_mesh);
                let mesh_cancel = cancel.clone();
                eprintln!("saif-bot mesh listener binding on {mesh_bind}");
                Some(tokio::spawn(async move {
                    serve_mesh(mesh_state, mesh_cancel).await
                }))
            } else {
                None
            };

        let tg_handle = telegram
            .and_then(|tg_cfg| TelegramApprovalAdapter::new(tg_cfg).ok())
            .map(|adapter| {
                spawn_long_poll_loop(
                    adapter,
                    Arc::clone(&state.broker),
                    Arc::clone(&store_arc),
                    cancel.clone(),
                )
            });

        let hk_cancel = cancel.clone();
        let hk_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = hk_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let mem = read_host_memory().ok();
                        if let Ok(Ok(topo)) = tokio::task::spawn_blocking(discover_tailscale_topology).await {
                            let max_sessions = mem
                                .as_ref()
                                .map(|m| ((m.total_mb().saturating_sub(1536)) / 600).clamp(1, 16) as u32)
                                .unwrap_or(4);
                            if let Ok(g) = store_for_hk.lock() {
                                let active = g
                                    .list_threads()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|t| t.migrated_to_node.is_none() && t.inbox_state != InboxState::Idle)
                                    .count();
                                let _ = merge_discovered_nodes(
                                    &g,
                                    &topo,
                                    mem.as_ref(),
                                    u32::try_from(active).unwrap_or(0),
                                    max_sessions,
                                    Utc::now().timestamp(),
                                );
                            }
                        }

                        let now = Utc::now().timestamp();
                        if let Ok(g) = store_for_hk.lock() {
                            if let Ok(mut profiles) = g.list_profiles() {
                                let recovered = FallbackFsm::recover_cooldowns(&mut profiles, now);
                                for pid in recovered {
                                    let _ = g.update_profile_state(
                                        &pid,
                                        AccountState::Active,
                                        None,
                                        None,
                                        now,
                                    );
                                }
                            }
                        }

                        if let Some(m) = mem {
                            let (def_cfg, def_mcp) = default_mcp_paths();
                            if let Ok(mcp) = run_mcp_audit_optional(
                                &def_cfg,
                                &def_mcp,
                                cfg_for_hk.guard.mcp_warn_mb,
                                cfg_for_hk.guard.mcp_warn_procs,
                            ) {
                                let peers: Vec<NodeSnapshot> = store_for_hk
                                    .lock()
                                    .ok()
                                    .and_then(|g| g.list_nodes().ok())
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter(|n| n.node_id != local_node_id)
                                    .collect();
                                let decision = SaifGuard::evaluate(
                                    HarnessKind::Agy,
                                    &m,
                                    &mcp,
                                    &peers,
                                    &cfg_for_hk.guard,
                                );
                                let _ = events_for_hk.send(WsServerEvent::GuardAdvisory {
                                    node_id: local_node_id.clone(),
                                    mem_available_mb: m.available_mb(),
                                    live_mcp_rss_mb: mcp.summary.total_rss_mb,
                                    decision: decision.kind_label().to_string(),
                                });
                            }
                        }
                    }
                }
            }
        });

        let sig_cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            sig_cancel.cancel();
        });

        eprintln!("saif-bot daemon listening on http://{bind_addr}");
        let res = serve(&web_cfg, state, cancel).await;
        hk_handle.abort();
        if let Some(h) = tg_handle {
            h.abort();
        }
        if let Some(mh) = mesh_handle {
            let _ = mh.await;
        }
        res
    })?;

    Ok(ExitCode::SUCCESS)
}

fn cmd_mesh_status(
    home: &Path,
    cfg: &SaifBotConfig,
    from_json: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let topology = match from_json {
        Some(path) => {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("failed reading Tailscale JSON {}", path.display()))?;
            parse_tailscale_status_json(&raw)?
        }
        None => discover_tailscale_topology()?,
    };
    let (_, store) = open_vault(home)?;
    let mem = read_host_memory().ok();
    let max_sessions = mem
        .as_ref()
        .map(|m| ((m.total_mb().saturating_sub(1536)) / 600).clamp(1, 16) as u32)
        .unwrap_or(4);
    let now = Utc::now().timestamp();
    let active = store
        .list_threads()?
        .into_iter()
        .filter(|t| t.migrated_to_node.is_none() && t.inbox_state != InboxState::Idle)
        .count();
    let nodes = merge_discovered_nodes(
        &store,
        &topology,
        mem.as_ref(),
        u32::try_from(active).unwrap_or(0),
        max_sessions,
        now,
    )?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "magic_dns_suffix": topology.magic_dns_suffix,
                "self_node_id": topology.self_node.node_id,
                "mesh_bind_port": cfg.mesh_bind_port,
                "nodes": nodes,
            }))?
        );
    } else {
        println!(
            "Tailscale Mesh (suffix={}, self={}, default_port={})",
            topology.magic_dns_suffix, topology.self_node.node_id, cfg.mesh_bind_port
        );
        println!(
            "{:<20} {:<16} {:<8} {:<8} {:<14} {:<8} MagicDNS",
            "Node", "TailscaleIP", "OS", "Status", "RAM(Avail/Tot)", "Sess"
        );
        println!("{}", "-".repeat(94));
        for n in &nodes {
            let ram = if n.total_ram_mb > 0 {
                format!("{}/{}M", n.avail_ram_mb, n.total_ram_mb)
            } else {
                "-".to_string()
            };
            println!(
                "{:<20} {:<16} {:<8} {:<8} {:<14} {}/{:<6} {}",
                n.node_id,
                n.tailscale_ip,
                n.os,
                n.status.as_str(),
                ram,
                n.active_sessions,
                n.max_sessions,
                n.magic_dns
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_mesh_init_keys(home: &Path, rotate: bool, json: bool) -> Result<ExitCode> {
    let scope = SecretScope::load_from_home(home, false, true);
    let existing_secret = scope.get_secret("SAIF_BOT_MESH_SECRET");
    let existing_key = scope.get_secret("SAIF_BOT_MESH_NODE_KEY");

    if rotate || existing_secret.is_none() {
        let secret = generate_cluster_secret()?;
        SecretScope::write_secret_to_env(home, "SAIF_BOT_MESH_SECRET", &secret)?;
    }

    let pubkey_b64 = if !rotate {
        if let Some(raw) = existing_key {
            NodeIdentityKey::from_pkcs8_b64(&raw)?.public_key_b64()
        } else {
            let (kp, pkcs8_b64) = NodeIdentityKey::generate()?;
            SecretScope::write_secret_to_env(home, "SAIF_BOT_MESH_NODE_KEY", &pkcs8_b64)?;
            kp.public_key_b64()
        }
    } else {
        let (kp, pkcs8_b64) = NodeIdentityKey::generate()?;
        SecretScope::write_secret_to_env(home, "SAIF_BOT_MESH_NODE_KEY", &pkcs8_b64)?;
        kp.public_key_b64()
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "cluster_secret_configured": true,
                "node_public_key": pubkey_b64,
                "env_file": home.join(".env"),
            }))?
        );
    } else {
        println!(
            "Mesh HMAC + Ed25519 keys ready in {} (0600)\nNode Ed25519 pubkey: {}",
            home.join(".env").display(),
            pubkey_b64
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_mesh_ping(
    home: &Path,
    target_addr: &str,
    node_id: Option<String>,
    secret: Option<String>,
    json: bool,
) -> Result<ExitCode> {
    let (cluster_secret, node_key) = load_mesh_credentials(home, secret)?;
    let self_id = node_id.unwrap_or_else(|| detect_local_hostname("local").to_ascii_lowercase());
    let client = MeshClient::new(self_id, cluster_secret, node_key)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pong = rt.block_on(client.ping(target_addr))?;

    let (_, store) = open_vault(home)?;
    let existing = store.get_node(&pong.node_id)?;
    let peer_ip = target_addr
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(':')
        .next()
        .unwrap_or_default()
        .to_string();
    store.upsert_node(&NodeSnapshot {
        node_id: pong.node_id.clone(),
        hostname: pong.hostname.clone(),
        magic_dns: existing
            .as_ref()
            .map(|n| n.magic_dns.clone())
            .unwrap_or_else(|| pong.hostname.clone()),
        tailscale_ip: existing
            .as_ref()
            .map(|n| n.tailscale_ip.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or(peer_ip),
        os: pong.os.clone(),
        total_ram_mb: pong.memory.total_mb(),
        avail_ram_mb: pong.memory.available_mb(),
        active_sessions: pong.active_sessions,
        max_sessions: pong.max_sessions,
        status: NodeStatus::Online,
        last_heartbeat_at: Utc::now().timestamp(),
    })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&pong)?);
    } else {
        println!(
            "Pong from '{}' ({}): RAM {}/{} MiB free, sessions {}/{}, profiles={}",
            pong.node_id,
            pong.os,
            pong.memory.available_mb(),
            pong.memory.total_mb(),
            pong.active_sessions,
            pong.max_sessions,
            pong.online_profiles
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_mesh_serve(
    home: &Path,
    cfg: &SaifBotConfig,
    bind: Option<String>,
    node_id: Option<String>,
    secret: Option<String>,
    allow_loopback: bool,
    max_sessions: u32,
    warm_repos: Vec<PathBuf>,
) -> Result<ExitCode> {
    let (cluster_secret, _) = load_mesh_credentials(home, secret)?;
    let (_, store) = open_vault(home)?;
    let (resolved_bind, resolved_id, resolved_host) = match bind {
        Some(b) => {
            let id = node_id.unwrap_or_else(|| detect_local_hostname("local").to_ascii_lowercase());
            let host = detect_local_hostname(&id);
            (b, id, host)
        }
        None => {
            let topo = discover_tailscale_topology()?;
            let sock = local_tailscale_bind_addr(&topo, cfg.mesh_bind_port)?;
            let id = node_id.unwrap_or_else(|| topo.self_node.node_id.clone());
            (sock.to_string(), id, topo.self_node.hostname)
        }
    };

    let mesh_cfg = MeshServerConfig {
        node_id: resolved_id,
        hostname: resolved_host,
        bind_addr: resolved_bind.clone(),
        cluster_secret,
        allow_loopback_for_tests: allow_loopback,
        max_sessions: max_sessions.max(1),
        max_skew_secs: DEFAULT_MAX_SKEW_SECS,
        warm_repos,
        ..Default::default()
    };
    let state = MeshState::new(
        home.to_path_buf(),
        cfg.clone(),
        mesh_cfg,
        Arc::new(Mutex::new(store)),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let cancel = CancellationToken::new();
        let sig_cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            sig_cancel.cancel();
        });
        eprintln!("saif-bot mesh serving signed RPC on {resolved_bind}");
        serve_mesh(state, cancel).await
    })?;
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_mesh_delegate(
    home: &Path,
    cfg: &SaifBotConfig,
    target: &str,
    repo: &Path,
    title: &str,
    harness_raw: &str,
    prompt: &str,
    profile: Option<String>,
    node_id: Option<String>,
    secret: Option<String>,
    json: bool,
) -> Result<ExitCode> {
    let harness: HarnessKind = harness_raw.parse()?;
    let (cluster_secret, node_key) = load_mesh_credentials(home, secret)?;
    let self_id = node_id.unwrap_or_else(|| detect_local_hostname("local").to_ascii_lowercase());
    let (_, store) = open_vault(home)?;

    let target_addr = if target.eq_ignore_ascii_case("auto") {
        let nodes = store.list_nodes()?;
        let profiles = store.list_profiles()?;
        let candidates = build_node_candidates(
            &nodes,
            &profiles,
            harness,
            Some(&self_id),
            &HashSet::new(),
            &HashMap::new(),
        );
        let picked =
            DelegateScheduler::pick_best(&candidates, harness, 20, &cfg.guard, cfg.mesh_bind_port, None)
                .context(
                    "no eligible mesh node found (run `saif-bot mesh status` & `mesh ping <addr>` first, or pass `--target <host:port>`)",
                )?;
        picked.mesh_addr
    } else {
        target.to_string()
    };

    let client = MeshClient::new(self_id, cluster_secret, node_key)?;
    let req = DelegateTaskRequest {
        parent_thread_id: None,
        title: title.to_string(),
        repo_root: repo.to_string_lossy().into_owned(),
        harness,
        profile_id: profile,
        prompt: prompt.to_string(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let resp = rt.block_on(client.delegate_task(&target_addr, &req))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "Delegated thread '{}' to node '{}' (branch={}, port={}, worktree={})",
            resp.thread_id, resp.node_id, resp.branch_name, resp.allocated_port, resp.worktree_path
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_move(
    home: &Path,
    cfg: &SaifBotConfig,
    args: ThreadMoveArgs,
    json: bool,
) -> Result<ExitCode> {
    let (cluster_secret, node_key) = load_mesh_credentials(home, args.secret)?;
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(&args.thread_id)?
        .with_context(|| format!("thread '{}' not found", args.thread_id))?;

    let target_addr = match args.target_addr {
        Some(a) => a,
        None => {
            let node = store
                .get_node(&args.to_node)?
                .with_context(|| format!("target node '{}' not found in SQLite nodes (run `saif-bot mesh status` or pass `--target-addr`)", args.to_node))?;
            if node.tailscale_ip.trim().is_empty() {
                bail!(
                    "target node '{}' has no tailscale_ip recorded; pass `--target-addr`",
                    args.to_node
                );
            }
            if node.tailscale_ip.contains(':') && !node.tailscale_ip.starts_with('[') {
                format!("[{}]:{}", node.tailscale_ip, cfg.mesh_bind_port)
            } else {
                format!("{}:{}", node.tailscale_ip, cfg.mesh_bind_port)
            }
        }
    };

    let self_id = args.node_id.unwrap_or_else(|| thread.owner_node_id.clone());
    let client = MeshClient::new(self_id, cluster_secret, node_key)?;
    let store_arc = Arc::new(Mutex::new(store));
    let remote_repo = args.remote_repo.to_string_lossy().into_owned();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let outcome = rt.block_on(MoveThreadCoordinator::move_thread(
        &store_arc,
        &client,
        MoveThreadParams {
            saif_bot_home: home,
            thread_id: &args.thread_id,
            target_node_id: &args.to_node,
            target_addr: &target_addr,
            remote_repo_path: &remote_repo,
        },
    ))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "Moved thread '{}' -> '{}' (remote_thread={}, branch={}, port={}, blocked_secret_files={})",
            outcome.source_thread_id,
            outcome.to_node_id,
            outcome.remote_thread_id,
            outcome.remote_branch_name,
            outcome.remote_allocated_port,
            outcome.bundle_meta.blocked_files.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_service_render(
    home: &Path,
    cfg: &SaifBotConfig,
    platform: ServicePlatform,
    binary: Option<PathBuf>,
    web_bind: Option<String>,
    mesh_bind: Option<String>,
    trust_tailscale_header: bool,
    node_id: Option<String>,
    label: String,
    out: Option<PathBuf>,
    json: bool,
) -> Result<ExitCode> {
    let default_bin = std::env::current_exe().unwrap_or_else(|_| {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/saif-bot"))
            .unwrap_or_else(|| PathBuf::from("saif-bot"))
    });
    let opts = ServiceRenderOptions {
        binary_path: binary.unwrap_or(default_bin),
        saif_bot_home: home.to_path_buf(),
        web_bind: web_bind.unwrap_or_else(|| cfg.web_bind_addr.clone()),
        mesh_bind,
        trust_tailscale_header,
        node_id,
        label,
    };
    let rendered = match platform {
        ServicePlatform::Systemd => render_systemd_unit(&opts),
        ServicePlatform::Launchd => render_launchd_plist(&opts),
    };
    if let Some(dest) = &out {
        saif_bot_core::atomic_write_bytes(dest, rendered.as_bytes(), false)
            .with_context(|| format!("failed writing service unit to {}", dest.display()))?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "platform": platform,
                "written_to": out,
                "options": opts,
                "content": rendered,
            }))?
        );
    } else if let Some(dest) = &out {
        println!("Wrote {:?} unit to {}", platform, dest.display());
    } else {
        print!("{rendered}");
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_service_tailscale_serve(
    cfg: &SaifBotConfig,
    web_bind: Option<String>,
    apply: bool,
    json: bool,
) -> Result<ExitCode> {
    let bind = web_bind.unwrap_or_else(|| cfg.web_bind_addr.clone());
    let plan = build_tailscale_serve_plan(&bind).map_err(anyhow::Error::msg)?;

    if apply {
        let out = Command::new(&plan.enable_cmd[0])
            .args(&plan.enable_cmd[1..])
            .output()
            .context("failed executing `tailscale serve`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "`tailscale serve` failed ({}): {}",
                out.status,
                stderr.trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "applied": true,
                    "plan": plan,
                    "stdout": stdout,
                }))?
            );
        } else {
            println!("Applied `tailscale serve` for {}", plan.target_url);
            if !stdout.is_empty() {
                println!("{stdout}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "applied": false,
                "plan": plan,
            }))?
        );
    } else {
        println!("Tailscale Serve dry-run plan (pass `--apply` to execute):");
        println!("  Enable: {}", plan.enable_cmd.join(" "));
        println!("  Status: {}", plan.status_cmd.join(" "));
        println!("  Reset:  {}", plan.reset_cmd.join(" "));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_thread_send(
    home: &Path,
    cfg: &SaifBotConfig,
    args: ThreadSendArgs,
    json: bool,
) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(&args.thread_id)?
        .with_context(|| format!("thread '{}' not found", args.thread_id))?;
    if let Some(dest) = &thread.migrated_to_node {
        bail!(
            "thread '{}' has migrated to node '{}' and is read-only",
            thread.thread_id,
            dest
        );
    }

    if let Some(pid) = &args.profile {
        if store.get_profile(pid)?.is_none() {
            bail!("profile '{pid}' not found");
        }
    }

    let review_xml = if args.include_annotations {
        let drafts = store.list_diff_annotations(&args.thread_id, Some("draft"))?;
        if drafts.is_empty() {
            String::new()
        } else {
            let payloads: Vec<DiffAnnotationPayload> = drafts
                .into_iter()
                .map(|d| DiffAnnotationPayload {
                    file_path: d.file_path,
                    hunk_header: d.hunk_header,
                    old_line: d.old_line,
                    new_line: d.new_line,
                    comment: d.comment,
                })
                .collect();
            format_diff_review_prompt(&thread.thread_id, &thread.branch_name, &payloads)
        }
    } else {
        String::new()
    };

    let raw_prompt = args.prompt.as_deref().unwrap_or("").trim();
    let final_prompt = match (raw_prompt.is_empty(), review_xml.is_empty()) {
        (true, true) => bail!("--prompt or draft annotations (--include-annotations) required"),
        (true, false) => review_xml,
        (false, true) => raw_prompt.to_string(),
        (false, false) => format!("{raw_prompt}\n\n{review_xml}"),
    };

    let seq = store.next_turn_seq(&thread.thread_id)?;
    let store_arc = Arc::new(Mutex::new(store));
    let scope = SecretScope::load_from_home(home, false, true);
    let factory = DefaultAdapterFactory;
    let preferred = args.profile.or(thread.active_profile_id);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let report = rt.block_on(async {
        let (ad_tx, mut ad_rx) = tokio::sync::mpsc::unbounded_channel::<AdapterEvent>();
        let (ho_tx, mut ho_rx) = tokio::sync::mpsc::unbounded_channel::<FallbackHandoffEvent>();

        let ad_task = tokio::spawn(async move {
            while let Some(ev) = ad_rx.recv().await {
                if !json {
                    match ev {
                        AdapterEvent::TextDelta(t) => {
                            print!("{}", redact_sensitive_text(&t));
                            let _ = std::io::stdout().flush();
                        }
                        AdapterEvent::ThinkingDelta(t) => {
                            eprint!("[thinking] {}", redact_sensitive_text(&t));
                        }
                        AdapterEvent::ToolStart { name, .. } => {
                            eprintln!("\n[tool:start] {name}");
                        }
                        AdapterEvent::ToolComplete { name, ok, .. } => {
                            eprintln!("[tool:done] {name} ({})", if ok { "ok" } else { "failed" });
                        }
                        AdapterEvent::SessionReady { .. } | AdapterEvent::Completed { .. } => {}
                    }
                }
            }
        });
        let ho_task = tokio::spawn(async move {
            while let Some(ho) = ho_rx.recv().await {
                if !json {
                    eprintln!(
                        "\n[fallback] {} -> {} ({})",
                        ho.from_profile, ho.to_profile, ho.reason
                    );
                }
            }
        });

        let exec = FallbackExecutor {
            store: Arc::clone(&store_arc),
            policy: &cfg.fallback,
            factory: &factory,
            saif_bot_home: home,
            scope: &scope,
        };
        let res = exec
            .execute_turn(
                &thread.thread_id,
                seq,
                preferred.as_deref(),
                thread.external_session_id,
                &final_prompt,
                Path::new(&thread.worktree_path),
                args.max_hops.max(1),
                ad_tx,
                Some(ho_tx),
                CancellationToken::new(),
            )
            .await;
        let _ = ad_task.await;
        let _ = ho_task.await;
        res
    })?;

    if args.include_annotations {
        if let Ok(g) = store_arc.lock() {
            let _ = g.mark_annotations_sent(&thread.thread_id, &report.turn_id);
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "thread_id": thread.thread_id,
                "turn_id": report.turn_id,
                "active_profile_id": report.active_profile_id,
                "active_harness": report.active_harness,
                "fallback_count": report.fallback_count,
                "stop_reason": report.output.stop_reason,
                "final_text": redact_sensitive_text(&report.output.final_text),
            }))?
        );
    } else {
        println!(
            "\n[done turn={} profile={} harness={} fallbacks={}]",
            report.turn_id, report.active_profile_id, report.active_harness, report.fallback_count
        );
    }
    Ok(ExitCode::SUCCESS)
}

struct RawModeRestore(bool);

impl Drop for RawModeRestore {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

fn cmd_thread_attach(home: &Path, args: ThreadAttachArgs) -> Result<ExitCode> {
    let (_, store) = open_vault(home)?;
    let thread = store
        .get_thread(&args.thread_id)?
        .with_context(|| format!("thread '{}' not found", args.thread_id))?;

    let sock_path = home.join("run").join(format!("{}.sock", thread.thread_id));
    let profile_opt = match &thread.active_profile_id {
        Some(pid) => store.get_profile(pid)?,
        None => None,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let exit_code = rt.block_on(async move {
        let _owned_pty = if !sock_path.exists() {
            if !args.spawn_shell {
                bail!(
                    "no active PTY socket at {} (pass `--spawn-shell` or start PTY via daemon)",
                    sock_path.display()
                );
            }
            let scope = SecretScope::load_from_home(home, false, true);
            let mut env = match profile_opt {
                Some(prof) => {
                    let layout = CapsuleManager::layout_for(
                        Path::new(&prof.capsule_dir),
                        &prof.profile_id,
                        prof.harness,
                    );
                    layout.harness_env(&scope, home)
                }
                None => {
                    let mut m = scope.build_child_env(home, &[]);
                    apply_headless_browser_guard(&mut m);
                    m
                }
            };
            env.insert("SAIF_THREAD_ID".to_string(), thread.thread_id.clone());
            if let Some(port) = thread.allocated_port {
                env.insert("SAIF_PORT_BASE".to_string(), port.to_string());
                env.insert("PORT".to_string(), port.to_string());
            }

            let shell = std::env::var("SHELL")
                .ok()
                .filter(|s| !s.trim().is_empty() && Path::new(s).exists())
                .unwrap_or_else(|| "/bin/sh".to_string());
            let cwd = if Path::new(&thread.worktree_path).is_dir() {
                PathBuf::from(&thread.worktree_path)
            } else {
                home.to_path_buf()
            };
            let sup = PtySupervisor::spawn(PtySessionConfig {
                thread_id: thread.thread_id.clone(),
                program: shell,
                args: Vec::new(),
                cwd,
                env,
                cols: 100,
                rows: 30,
                scrollback_limit_bytes: 256 * 1024,
            })?;
            let srv = PtySocketServer::bind(sock_path.clone(), Arc::clone(&sup))?;
            let _ = store.update_thread_state(
                &thread.thread_id,
                thread.inbox_state,
                None,
                None,
                Some(&sock_path.to_string_lossy()),
                Utc::now().timestamp(),
            );
            Some((sup, srv))
        } else {
            None
        };

        let mut client = PtySocketClient::connect(&sock_path).await?;
        let is_tty = std::io::stdin().is_terminal();
        let _raw_guard = RawModeRestore(if is_tty {
            crossterm::terminal::enable_raw_mode().is_ok()
        } else {
            false
        });

        let mut stdin = tokio::io::stdin();
        let mut stdin_open = true;
        let mut buf = [0u8; 1024];

        loop {
            tokio::select! {
                msg_res = client.read_msg() => {
                    match msg_res? {
                        Some(PtyIpcServerMsg::Snapshot { scrollback_b64, lines, .. }) => {
                            if let Ok(raw) = BASE64.decode(scrollback_b64.as_bytes()) {
                                if !raw.is_empty() {
                                    let txt = String::from_utf8_lossy(&raw);
                                    let safe = redact_sensitive_text(&txt);
                                    print!("{safe}");
                                } else {
                                    for l in lines {
                                        if !l.is_empty() {
                                            println!("{}", redact_sensitive_text(&l));
                                        }
                                    }
                                }
                            }
                            let _ = std::io::stdout().flush();
                        }
                        Some(PtyIpcServerMsg::Chunk { bytes_b64 }) => {
                            if let Ok(raw) = BASE64.decode(bytes_b64.as_bytes()) {
                                let txt = String::from_utf8_lossy(&raw);
                                print!("{}", redact_sensitive_text(&txt));
                                let _ = std::io::stdout().flush();
                            }
                        }
                        Some(PtyIpcServerMsg::Exited { exit_code }) => {
                            return Ok::<i32, anyhow::Error>(exit_code.unwrap_or(0));
                        }
                        Some(PtyIpcServerMsg::Error { message }) => {
                            eprintln!("pty error: {}", redact_sensitive_text(&message));
                        }
                        None => return Ok(0),
                    }
                }
                read_res = stdin.read(&mut buf), if stdin_open => {
                    match read_res {
                        Ok(0) => {
                            stdin_open = false;
                        }
                        Ok(n) => {
                            let slice = &buf[..n];
                            if let Some(pos) = slice.iter().position(|&b| b == 0x1d) {
                                if pos > 0 {
                                    let _ = client.send_input(&slice[..pos]).await;
                                }
                                let _ = client.detach().await;
                                println!("\r\n[detached]");
                                return Ok(0);
                            }
                            client.send_input(slice).await?;
                        }
                        Err(_) => {
                            stdin_open = false;
                        }
                    }
                }
            }
        }
    })?;

    Ok(ExitCode::from(
        u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1),
    ))
}

fn cmd_tui(home: &Path, args: TuiArgs) -> Result<ExitCode> {
    let scope = SecretScope::load_from_home(home, false, true);
    let token = args
        .token
        .or_else(|| scope.get_secret("SAIF_BOT_AUTH_TOKEN"));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_tui(TuiConnectConfig {
        ws_url: args.ws_url,
        bearer_token: token,
        saif_bot_home: home.to_path_buf(),
    }))?;
    Ok(ExitCode::SUCCESS)
}
