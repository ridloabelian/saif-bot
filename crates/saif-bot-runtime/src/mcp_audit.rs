use crate::guard::GuardError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const LIVE_PROCESS_PATTERNS: &[&str] = &[
    "mcp-server-",
    "@modelcontextprotocol/server-",
    "github-mcp-server",
    "memory/mcp_server.py",
    "rem/dist/cli.js mcp",
    "vps-mcp/src/server.mjs",
];

fn legacy_server_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)mcp-server-([a-z0-9_-]+)").unwrap_or_else(|_| unreachable!())
    })
}

/// Classification of configured MCP server transport & parallel memory multiplier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpServerKind {
    RemoteHttp,
    NativeOrPython,
    NpxWrapper,
}

impl McpServerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RemoteHttp => "remote-http",
            Self::NativeOrPython => "native-or-python",
            Self::NpxWrapper => "npx-wrapper",
        }
    }

    pub fn estimated_per_session_mb(self) -> u64 {
        match self {
            Self::RemoteHttp => 0,
            Self::NativeOrPython => 20,
            Self::NpxWrapper => 140,
        }
    }

    pub fn risk_label(self) -> &'static str {
        match self {
            Self::RemoteHttp => "none",
            Self::NativeOrPython => "low",
            Self::NpxWrapper => "high_parallel_multiplier",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredMcpServer {
    pub name: String,
    pub loaded_in_cli: bool,
    pub kind: McpServerKind,
    pub estimated_per_session_mb: u64,
    pub target: String,
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfigReport {
    pub config_path: PathBuf,
    pub mcp_dir: PathBuf,
    pub configured: Vec<ConfiguredMcpServer>,
    pub loaded_dirs: Vec<String>,
    pub extra_loaded_dirs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveMcpProcess {
    pub pid: u32,
    pub ppid: u32,
    pub rss_kb: u64,
    pub rss_mb: f64,
    pub cmd: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LegacyNpxHit {
    pub server: String,
    pub pid: u32,
    pub ppid: u32,
    pub rss_mb: f64,
    pub configured_kind: String,
    pub parent_cmd: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpAdvisory {
    pub code: String,
    pub severity: String,
    pub message: String,
    pub details: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpAuditSummary {
    pub configured_servers: usize,
    pub loaded_cli_dirs: usize,
    pub live_processes: usize,
    pub total_rss_mb: f64,
    pub full_session_mcp_mb: u64,
    pub slim_session_mcp_mb: u64,
    pub warning_count: usize,
    pub has_warnings: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpAuditReport {
    pub summary: McpAuditSummary,
    pub config: McpConfigReport,
    pub live_processes: Vec<LiveMcpProcess>,
    pub advisories: Vec<McpAdvisory>,
}

impl McpAuditReport {
    pub fn stripped_npx_candidates(&self) -> Vec<String> {
        let has_loaded = !self.config.loaded_dirs.is_empty();
        self.config
            .configured
            .iter()
            .filter(|c| c.kind == McpServerKind::NpxWrapper && (!has_loaded || c.loaded_in_cli))
            .map(|c| c.name.clone())
            .collect()
    }
}

/// Classify a single `mcpServers.<name>` entry into `RemoteHttp`, `NativeOrPython`, or `NpxWrapper`.
pub fn classify_server_entry(entry: &Value) -> (McpServerKind, String) {
    if let Some(url) = entry.get("url").and_then(Value::as_str) {
        if !url.trim().is_empty() {
            return (McpServerKind::RemoteHttp, url.trim().to_string());
        }
    }

    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let args: Vec<String> = entry
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut full_parts = Vec::new();
    if !command.is_empty() {
        full_parts.push(command.clone());
    }
    full_parts.extend(args.iter().cloned());
    let full_cmd = full_parts.join(" ");

    let cmd_base = Path::new(&command)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let is_npx_cmd = (cmd_base == "npx" || cmd_base == "npm")
        && (cmd_base == "npx"
            || args.iter().take(2).any(|a| a == "exec")
            || full_cmd.contains("npx ")
            || full_cmd.contains("npm exec"));

    if is_npx_cmd {
        (McpServerKind::NpxWrapper, full_cmd)
    } else {
        (McpServerKind::NativeOrPython, full_cmd)
    }
}

/// Load and classify `mcp_config.json` strictly (returns error if `config_path` is absent).
pub fn load_mcp_config(config_path: &Path, mcp_dir: &Path) -> Result<McpConfigReport, GuardError> {
    if !config_path.is_file() {
        return Err(GuardError::Io {
            path: config_path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("MCP config not found: {}", config_path.display()),
            ),
        });
    }
    let raw_text = fs::read_to_string(config_path).map_err(|source| GuardError::Io {
        path: config_path.to_path_buf(),
        source,
    })?;
    let parsed: Value = serde_json::from_str(&raw_text)?;
    let servers = parsed
        .get("mcpServers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut loaded_dirs = Vec::new();
    if mcp_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(mcp_dir) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    if let Some(name) = entry.file_name().to_str() {
                        loaded_dirs.push(name.to_string());
                    }
                }
            }
        }
    }
    loaded_dirs.sort();
    let loaded_set: BTreeSet<String> = loaded_dirs.iter().cloned().collect();

    let mut sorted_names: Vec<String> = servers.keys().cloned().collect();
    sorted_names.sort();

    let mut configured = Vec::new();
    let mut configured_names = BTreeSet::new();
    for name in sorted_names {
        let Some(entry) = servers.get(&name) else {
            continue;
        };
        if !entry.is_object() {
            continue;
        }
        let (kind, target) = classify_server_entry(entry);
        configured_names.insert(name.clone());
        configured.push(ConfiguredMcpServer {
            loaded_in_cli: loaded_set.contains(&name),
            name,
            kind,
            estimated_per_session_mb: kind.estimated_per_session_mb(),
            target,
            risk: kind.risk_label().to_string(),
        });
    }

    let extra_loaded_dirs = loaded_dirs
        .iter()
        .filter(|d| !configured_names.contains(*d))
        .cloned()
        .collect();

    Ok(McpConfigReport {
        config_path: config_path.to_path_buf(),
        mcp_dir: mcp_dir.to_path_buf(),
        configured,
        loaded_dirs,
        extra_loaded_dirs,
    })
}

/// Optional variant used by `doctor` / `guard ram` on hosts where `mcp_config.json` does not exist yet.
pub fn load_mcp_config_optional(
    config_path: &Path,
    mcp_dir: &Path,
) -> Result<McpConfigReport, GuardError> {
    if !config_path.is_file() {
        return Ok(McpConfigReport {
            config_path: config_path.to_path_buf(),
            mcp_dir: mcp_dir.to_path_buf(),
            configured: Vec::new(),
            loaded_dirs: Vec::new(),
            extra_loaded_dirs: Vec::new(),
        });
    }
    load_mcp_config(config_path, mcp_dir)
}

/// Inspect live MCP processes (`/proc` on Linux, `ps -eo pid=,ppid=,rss=,command=` elsewhere).
pub fn inspect_live_mcp_processes() -> Result<Vec<LiveMcpProcess>, GuardError> {
    #[cfg(target_os = "linux")]
    {
        inspect_live_mcp_processes_from_proc(Path::new("/proc"), std::process::id())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps")
            .args(["-eo", "pid=,ppid=,rss=,command="])
            .output()
            .map_err(|source| GuardError::Io {
                path: PathBuf::from("ps"),
                source,
            })?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        Ok(parse_ps_mcp_processes(
            &String::from_utf8_lossy(&out.stdout),
            std::process::id(),
        ))
    }
}

/// Pure parser for BSD/POSIX `ps -eo pid=,ppid=,rss=,command=` output (used on macOS).
pub fn parse_ps_mcp_processes(ps_output: &str, self_pid: u32) -> Vec<LiveMcpProcess> {
    let mut procs = Vec::new();
    for line in ps_output.lines() {
        let mut parts = line.split_whitespace();
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(ppid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(rss_kb) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let cmd = parts.collect::<Vec<_>>().join(" ");
        if cmd.is_empty() || cmd.contains("mcp_audit.py") {
            continue;
        }
        if !LIVE_PROCESS_PATTERNS.iter().any(|pat| cmd.contains(pat)) {
            continue;
        }
        let rss_mb = ((rss_kb as f64 / 1024.0) * 10.0).round() / 10.0;
        procs.push(LiveMcpProcess {
            pid,
            ppid,
            rss_kb,
            rss_mb,
            cmd,
        });
    }
    procs.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb).then_with(|| a.pid.cmp(&b.pid)));
    procs
}

/// Testable `/proc` reader supporting mock proc trees.
pub fn inspect_live_mcp_processes_from_proc(
    proc_root: &Path,
    self_pid: u32,
) -> Result<Vec<LiveMcpProcess>, GuardError> {
    let entries = fs::read_dir(proc_root).map_err(|source| GuardError::Io {
        path: proc_root.to_path_buf(),
        source,
    })?;
    let mut procs = Vec::new();

    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(cmd) = read_proc_cmdline(&pid_dir.join("cmdline")) else {
            continue;
        };
        if cmd.is_empty() || cmd.contains("mcp_audit.py") {
            continue;
        }
        if !LIVE_PROCESS_PATTERNS.iter().any(|pat| cmd.contains(pat)) {
            continue;
        }
        let Ok((ppid, rss_kb)) = read_proc_status(&pid_dir.join("status")) else {
            continue;
        };
        let rss_mb = ((rss_kb as f64 / 1024.0) * 10.0).round() / 10.0;
        procs.push(LiveMcpProcess {
            pid,
            ppid,
            rss_kb,
            rss_mb,
            cmd,
        });
    }

    procs.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb).then_with(|| a.pid.cmp(&b.pid)));
    Ok(procs)
}

fn read_proc_cmdline(path: &Path) -> std::io::Result<String> {
    let raw = fs::read(path)?;
    if raw.is_empty() {
        return Ok(String::new());
    }
    let parts: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect();
    Ok(parts.join(" "))
}

fn read_proc_status(path: &Path) -> std::io::Result<(u32, u64)> {
    let content = fs::read_to_string(path)?;
    let mut ppid: u32 = 0;
    let mut rss_kb: u64 = 0;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                ppid = v;
            }
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(v) = num.parse::<u64>() {
                    rss_kb = v;
                }
            }
        }
    }
    Ok((ppid, rss_kb))
}

fn read_parent_cmd(proc_root: &Path, ppid: u32) -> String {
    if ppid == 0 {
        return String::new();
    }
    read_proc_cmdline(&proc_root.join(ppid.to_string()).join("cmdline")).unwrap_or_default()
}

/// Generate non-destructive hygiene and parallel footprint advisories matching `mcp_audit.py`.
pub fn build_advisories(
    config_report: &McpConfigReport,
    procs: &[LiveMcpProcess],
    warn_mb: f64,
    warn_procs: usize,
) -> Vec<McpAdvisory> {
    build_advisories_with_proc(
        config_report,
        procs,
        warn_mb,
        warn_procs,
        Path::new("/proc"),
    )
}

pub fn build_advisories_with_proc(
    config_report: &McpConfigReport,
    procs: &[LiveMcpProcess],
    warn_mb: f64,
    warn_procs: usize,
    proc_root: &Path,
) -> Vec<McpAdvisory> {
    let mut advisories = Vec::new();
    let configured_by_name: BTreeMap<&str, &ConfiguredMcpServer> = config_report
        .configured
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();

    let mut legacy_hits = Vec::new();
    for proc_item in procs {
        let cmd = &proc_item.cmd;
        let is_npx =
            cmd.contains("/.npm/_npx/") || cmd.starts_with("npm exec ") || cmd.contains(" npx ");
        if !is_npx {
            continue;
        }
        let mut matched_name: Option<String> = None;
        if let Some(caps) = legacy_server_re().captures(cmd) {
            let candidate = caps[1].to_ascii_lowercase();
            if configured_by_name.contains_key(candidate.as_str()) {
                matched_name = Some(candidate);
            }
        }
        if matched_name.is_none()
            && cmd.contains("server-github")
            && configured_by_name.contains_key("github")
        {
            matched_name = Some("github".to_string());
        }
        if let Some(name) = matched_name {
            if let Some(cfg) = configured_by_name.get(name.as_str()) {
                if cfg.kind != McpServerKind::NpxWrapper {
                    legacy_hits.push(LegacyNpxHit {
                        server: name,
                        pid: proc_item.pid,
                        ppid: proc_item.ppid,
                        rss_mb: proc_item.rss_mb,
                        configured_kind: cfg.kind.as_str().to_string(),
                        parent_cmd: read_parent_cmd(proc_root, proc_item.ppid),
                    });
                }
            }
        }
    }

    if !legacy_hits.is_empty() {
        let pids: Vec<String> = legacy_hits.iter().map(|h| h.pid.to_string()).collect();
        let legacy_mb = ((legacy_hits.iter().map(|h| h.rss_mb).sum::<f64>()) * 10.0).round() / 10.0;
        let mut servers: Vec<String> = legacy_hits.iter().map(|h| h.server.clone()).collect();
        servers.sort();
        servers.dedup();
        advisories.push(McpAdvisory {
            code: "legacy_npx_duplicate".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "Live legacy npx MCP process(es) ({}; PIDs {}; {:.1} MB RSS) remain attached to an older parent daemon even though mcp_config.json uses a non-npx target.",
                servers.join(", "),
                pids.join(", "),
                legacy_mb
            ),
            details: serde_json::to_value(&legacy_hits).unwrap_or(Value::Null),
        });
    }

    let active_npx: Vec<String> = config_report
        .configured
        .iter()
        .filter(|c| c.kind == McpServerKind::NpxWrapper && c.loaded_in_cli)
        .map(|c| c.name.clone())
        .collect();
    if !active_npx.is_empty() {
        advisories.push(McpAdvisory {
            code: "npx_parallel_multiplier".to_string(),
            severity: "info".to_string(),
            message: format!(
                "Loaded npx-wrapper server(s) ({}) spawn ~140 MB per parallel session.",
                active_npx.join(", ")
            ),
            details: serde_json::to_value(&active_npx).unwrap_or(Value::Null),
        });
    }

    let total_kb: u64 = procs.iter().map(|p| p.rss_kb).sum();
    let total_mb = ((total_kb as f64 / 1024.0) * 10.0).round() / 10.0;
    if total_mb > warn_mb || procs.len() > warn_procs {
        advisories.push(McpAdvisory {
            code: "high_mcp_footprint".to_string(),
            severity: "warn".to_string(),
            message: format!(
                "Live MCP footprint is {:.1} MB across {} processes (thresholds: >{:.1} MB or >{} processes).",
                total_mb,
                procs.len(),
                warn_mb,
                warn_procs
            ),
            details: serde_json::json!({
                "total_mb": total_mb,
                "process_count": procs.len(),
            }),
        });
    }

    advisories
}

pub fn summarize_mcp_report(
    config: McpConfigReport,
    live_processes: Vec<LiveMcpProcess>,
    advisories: Vec<McpAdvisory>,
) -> McpAuditReport {
    let total_kb: u64 = live_processes.iter().map(|p| p.rss_kb).sum();
    let total_rss_mb = ((total_kb as f64 / 1024.0) * 10.0).round() / 10.0;
    let has_loaded = !config.loaded_dirs.is_empty();

    let full_session_mcp_mb: u64 = config
        .configured
        .iter()
        .filter(|c| !has_loaded || c.loaded_in_cli)
        .map(|c| c.estimated_per_session_mb)
        .sum();
    let slim_session_mcp_mb: u64 = config
        .configured
        .iter()
        .filter(|c| (!has_loaded || c.loaded_in_cli) && c.kind != McpServerKind::NpxWrapper)
        .map(|c| c.estimated_per_session_mb)
        .sum();

    let warning_count = advisories.iter().filter(|a| a.severity == "warn").count();
    let summary = McpAuditSummary {
        configured_servers: config.configured.len(),
        loaded_cli_dirs: config.loaded_dirs.len(),
        live_processes: live_processes.len(),
        total_rss_mb,
        full_session_mcp_mb,
        slim_session_mcp_mb,
        warning_count,
        has_warnings: warning_count > 0,
    };

    McpAuditReport {
        summary,
        config,
        live_processes,
        advisories,
    }
}

pub fn run_mcp_audit(
    config_path: &Path,
    mcp_dir: &Path,
    warn_mb: f64,
    warn_procs: usize,
) -> Result<McpAuditReport, GuardError> {
    let config = load_mcp_config(config_path, mcp_dir)?;
    let procs = inspect_live_mcp_processes()?;
    let advisories = build_advisories(&config, &procs, warn_mb, warn_procs);
    Ok(summarize_mcp_report(config, procs, advisories))
}

pub fn run_mcp_audit_optional(
    config_path: &Path,
    mcp_dir: &Path,
    warn_mb: f64,
    warn_procs: usize,
) -> Result<McpAuditReport, GuardError> {
    let config = load_mcp_config_optional(config_path, mcp_dir)?;
    let procs = inspect_live_mcp_processes()?;
    let advisories = build_advisories(&config, &procs, warn_mb, warn_procs);
    Ok(summarize_mcp_report(config, procs, advisories))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn classifies_servers_and_scans_mock_proc_with_legacy_detection() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("mcp_config.json");
        let mcp_dir = tmp.path().join("mcp");
        fs::create_dir_all(mcp_dir.join("cloudflare")).unwrap();
        fs::create_dir_all(mcp_dir.join("github")).unwrap();

        fs::write(
            &cfg_path,
            r#"{
              "mcpServers": {
                "context7": {"url": "https://mcp.context7.com/mcp"},
                "github": {"command": "/home/ridlo/.local/bin/github-mcp-server", "args": ["stdio"]},
                "cloudflare": {"command": "npm", "args": ["exec", "@cloudflare/mcp-server-cloudflare"]}
              }
            }"#,
        )
        .unwrap();

        let proc_root = tmp.path().join("proc");
        fs::create_dir_all(proc_root.join("100")).unwrap();
        fs::write(
            proc_root.join("100/cmdline"),
            b"/home/ridlo/.local/bin/agy\0",
        )
        .unwrap();

        fs::create_dir_all(proc_root.join("201")).unwrap();
        fs::write(
            proc_root.join("201/cmdline"),
            b"node\0/home/ridlo/.npm/_npx/123/node_modules/.bin/mcp-server-github\0",
        )
        .unwrap();
        fs::write(
            proc_root.join("201/status"),
            "Name:\tnode\nPPid:\t100\nVmRSS:\t  143360 kB\n",
        )
        .unwrap();

        let cfg_report = load_mcp_config(&cfg_path, &mcp_dir).unwrap();
        assert_eq!(cfg_report.configured.len(), 3);
        let procs = inspect_live_mcp_processes_from_proc(&proc_root, 9999).unwrap();
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].rss_kb, 143360);

        let advisories = build_advisories_with_proc(&cfg_report, &procs, 250.0, 10, &proc_root);
        let codes: Vec<&str> = advisories.iter().map(|a| a.code.as_str()).collect();
        assert!(codes.contains(&"legacy_npx_duplicate"));
        assert!(codes.contains(&"npx_parallel_multiplier"));

        let summary = summarize_mcp_report(cfg_report, procs, advisories);
        assert_eq!(summary.summary.full_session_mcp_mb, 160);
        assert_eq!(summary.summary.slim_session_mcp_mb, 20);
    }

    #[test]
    fn parses_bsd_ps_output_for_macos_mcp_processes() {
        let ps = "\
  101     1   12000 /usr/bin/zsh -l
  205   101  165680 node /Users/ridlo/.npm/_npx/abc/node_modules/.bin/mcp-server-cloudflare
  309   101   20480 /opt/homebrew/bin/github-mcp-server stdio
  999   101   50000 node mcp-server-self-ignore
";
        let procs = parse_ps_mcp_processes(ps, 999);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 205);
        assert_eq!(procs[0].rss_kb, 165680);
        assert_eq!(procs[1].pid, 309);
    }
}
