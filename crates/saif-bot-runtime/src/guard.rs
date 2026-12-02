use crate::mcp_audit::McpAuditReport;
use crate::meminfo::HostMemorySnapshot;
use saif_bot_core::{GuardConfig, HarnessKind, NodeSnapshot, NodeStatus};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("failed parsing /proc/meminfo: {0}")]
    MemInfoParse(String),
}

/// Deterministic admission outcome produced by `SaifGuard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AdmissionDecision {
    AdmitLocal {
        projected_rss_mb: u64,
        margin_mb: i64,
    },
    AdmitSlimMcp {
        projected_rss_mb: u64,
        margin_mb: i64,
        stripped_npx_servers: Vec<String>,
    },
    OffloadRemote {
        target_node_id: String,
        target_hostname: String,
        target_avail_ram_mb: u64,
        projected_rss_mb: u64,
        reason: String,
    },
    RejectBackpressure {
        required_mb: u64,
        available_mb: u64,
        reserve_mb: u64,
        suggested_harness: Option<HarnessKind>,
        reason: String,
    },
}

impl AdmissionDecision {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::AdmitLocal { .. } => "admit_local",
            Self::AdmitSlimMcp { .. } => "admit_slim_mcp",
            Self::OffloadRemote { .. } => "offload_remote",
            Self::RejectBackpressure { .. } => "reject_backpressure",
        }
    }
}

/// RAM-aware admission control & MCP hygiene guard (`SAIF-Guard`).
pub struct SaifGuard;

impl SaifGuard {
    pub fn evaluate(
        harness: HarnessKind,
        mem: &HostMemorySnapshot,
        mcp_report: &McpAuditReport,
        peers: &[NodeSnapshot],
        cfg: &GuardConfig,
    ) -> AdmissionDecision {
        let avail_mb = mem.available_mb();
        let avail_i64 = i64::try_from(avail_mb).unwrap_or(i64::MAX);
        let reserve_i64 = i64::try_from(cfg.safety_reserve_mb).unwrap_or(i64::MAX);
        let slim_threshold_i64 = i64::try_from(cfg.slim_mcp_threshold_mb).unwrap_or(i64::MAX);

        let full_projected = harness
            .base_rss_mb(false)
            .saturating_add(mcp_report.summary.full_session_mcp_mb);
        let full_margin =
            avail_i64.saturating_sub(i64::try_from(full_projected).unwrap_or(i64::MAX));

        let stripped_npx = mcp_report.stripped_npx_candidates();
        let slim_projected = harness
            .base_rss_mb(true)
            .saturating_add(mcp_report.summary.slim_session_mcp_mb);
        let slim_margin =
            avail_i64.saturating_sub(i64::try_from(slim_projected).unwrap_or(i64::MAX));

        if full_margin >= slim_threshold_i64 {
            return AdmissionDecision::AdmitLocal {
                projected_rss_mb: full_projected,
                margin_mb: full_margin,
            };
        }

        if cfg.allow_slim_mcp
            && (!stripped_npx.is_empty() || harness == HarnessKind::Agy)
            && slim_margin >= reserve_i64
            && slim_projected < full_projected
        {
            return AdmissionDecision::AdmitSlimMcp {
                projected_rss_mb: slim_projected,
                margin_mb: slim_margin,
                stripped_npx_servers: stripped_npx,
            };
        }

        if full_margin >= reserve_i64 {
            return AdmissionDecision::AdmitLocal {
                projected_rss_mb: full_projected,
                margin_mb: full_margin,
            };
        }

        // Local host is below safety reserve; evaluate healthy Tailscale peer nodes.
        let mut eligible_peers: Vec<&NodeSnapshot> = peers
            .iter()
            .filter(|n| {
                n.status == NodeStatus::Online
                    && n.active_sessions < n.max_sessions
                    && i64::try_from(n.avail_ram_mb)
                        .unwrap_or(0)
                        .saturating_sub(i64::try_from(full_projected).unwrap_or(i64::MAX))
                        >= reserve_i64
            })
            .collect();
        eligible_peers.sort_by(|a, b| {
            b.avail_ram_mb
                .cmp(&a.avail_ram_mb)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        if let Some(best) = eligible_peers.first() {
            return AdmissionDecision::OffloadRemote {
                target_node_id: best.node_id.clone(),
                target_hostname: best.hostname.clone(),
                target_avail_ram_mb: best.avail_ram_mb,
                projected_rss_mb: full_projected,
                reason: format!(
                    "local MemAvailable ({avail_mb} MiB) margin after {full_projected} MiB projected RSS is below {} MiB safety reserve",
                    cfg.safety_reserve_mb
                ),
            };
        }

        let saif_projected = HarnessKind::SaifAcp
            .base_rss_mb(true)
            .saturating_add(mcp_report.summary.slim_session_mcp_mb);
        let saif_margin =
            avail_i64.saturating_sub(i64::try_from(saif_projected).unwrap_or(i64::MAX));
        let suggested_harness = if harness != HarnessKind::SaifAcp && saif_margin >= reserve_i64 {
            Some(HarnessKind::SaifAcp)
        } else {
            None
        };

        AdmissionDecision::RejectBackpressure {
            required_mb: full_projected,
            available_mb: avail_mb,
            reserve_mb: cfg.safety_reserve_mb,
            suggested_harness,
            reason: format!(
                "insufficient RAM locally ({avail_mb} MiB available vs {full_projected} MiB projected + {} MiB reserve) and no eligible remote peer",
                cfg.safety_reserve_mb
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_audit::{ConfiguredMcpServer, McpAuditSummary, McpConfigReport, McpServerKind};

    fn mk_mcp_report(full_mb: u64, slim_mb: u64, with_npx: bool) -> McpAuditReport {
        let configured = if with_npx {
            vec![
                ConfiguredMcpServer {
                    name: "cloudflare".into(),
                    loaded_in_cli: true,
                    kind: McpServerKind::NpxWrapper,
                    estimated_per_session_mb: 140,
                    target: "npm exec @cloudflare/mcp-server-cloudflare".into(),
                    risk: "high_parallel_multiplier".into(),
                },
                ConfiguredMcpServer {
                    name: "github".into(),
                    loaded_in_cli: true,
                    kind: McpServerKind::NativeOrPython,
                    estimated_per_session_mb: 20,
                    target: "github-mcp-server".into(),
                    risk: "low".into(),
                },
            ]
        } else {
            Vec::new()
        };
        let loaded_dirs = configured.iter().map(|c| c.name.clone()).collect();
        McpAuditReport {
            summary: McpAuditSummary {
                configured_servers: configured.len(),
                loaded_cli_dirs: if with_npx { 2 } else { 0 },
                live_processes: 0,
                total_rss_mb: 0.0,
                full_session_mcp_mb: full_mb,
                slim_session_mcp_mb: slim_mb,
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
        }
    }

    fn mk_mem(avail_mb: u64) -> HostMemorySnapshot {
        HostMemorySnapshot {
            total_kb: 7623 * 1024,
            free_kb: 512 * 1024,
            available_kb: avail_mb * 1024,
            swap_total_kb: 1987 * 1024,
            swap_free_kb: 1300 * 1024,
        }
    }

    #[test]
    fn guard_exercises_local_slim_offload_and_backpressure_branches() {
        let cfg = GuardConfig::default();
        let mcp = mk_mcp_report(160, 20, true);

        // Plenty of RAM -> AdmitLocal
        let d1 = SaifGuard::evaluate(HarnessKind::Agy, &mk_mem(4000), &mcp, &[], &cfg);
        assert!(matches!(
            d1,
            AdmissionDecision::AdmitLocal {
                projected_rss_mb: 660,
                ..
            }
        ));

        // Tight RAM above slim reserve -> AdmitSlimMcp
        let d2 = SaifGuard::evaluate(HarnessKind::Agy, &mk_mem(1400), &mcp, &[], &cfg);
        assert!(matches!(
            d2,
            AdmissionDecision::AdmitSlimMcp {
                projected_rss_mb: 340,
                ..
            }
        ));

        // Very tight RAM with online peer -> OffloadRemote
        let peer = NodeSnapshot {
            node_id: "gmktec".into(),
            hostname: "gmktec".into(),
            magic_dns: "gmktec.tail55b8e3.ts.net".into(),
            tailscale_ip: "100.101.211.85".into(),
            os: "linux".into(),
            total_ram_mb: 32000,
            avail_ram_mb: 16000,
            active_sessions: 1,
            max_sessions: 5,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        };
        let d3 = SaifGuard::evaluate(HarnessKind::Agy, &mk_mem(1100), &mcp, &[peer], &cfg);
        assert!(
            matches!(d3, AdmissionDecision::OffloadRemote { ref target_node_id, .. } if target_node_id == "gmktec")
        );

        // Tight RAM with no peer -> RejectBackpressure suggesting SaifAcp
        let d4 = SaifGuard::evaluate(HarnessKind::Agy, &mk_mem(1100), &mcp, &[], &cfg);
        assert!(matches!(
            d4,
            AdmissionDecision::RejectBackpressure {
                suggested_harness: Some(HarnessKind::SaifAcp),
                ..
            }
        ));
    }
}
