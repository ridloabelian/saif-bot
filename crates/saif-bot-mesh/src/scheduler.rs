use saif_bot_core::{GuardConfig, HarnessKind, LoginProfileRecord, NodeSnapshot, NodeStatus};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCandidate {
    pub node: NodeSnapshot,
    pub routable_profiles_for_harness: u32,
    pub warm_repo: bool,
    pub mesh_addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledNode {
    pub node_id: String,
    pub hostname: String,
    pub mesh_addr: String,
    pub score: i64,
    pub headroom_mb: i64,
    pub warm_repo: bool,
    pub routable_profiles_for_harness: u32,
}

/// Weighted Fleet Scheduler (`DelegateScheduler`) ranking online Tailscale peer nodes for
/// `delegate_task` and RAM-pressure offload.
pub struct DelegateScheduler;

impl DelegateScheduler {
    pub fn rank_candidates(
        candidates: &[NodeCandidate],
        harness: HarnessKind,
        mcp_est_mb: u64,
        guard_cfg: &GuardConfig,
        mesh_port: u16,
        preferred_node: Option<&str>,
    ) -> Vec<ScheduledNode> {
        let projected_rss_mb = harness.base_rss_mb(false).saturating_add(mcp_est_mb);
        let reserve_i64 = i64::try_from(guard_cfg.safety_reserve_mb).unwrap_or(i64::MAX);
        let projected_i64 = i64::try_from(projected_rss_mb).unwrap_or(i64::MAX);

        let mut ranked = Vec::new();
        for c in candidates {
            if let Some(pref) = preferred_node {
                if c.node.node_id != pref {
                    continue;
                }
            }
            if c.node.status != NodeStatus::Online {
                continue;
            }
            if c.node.active_sessions >= c.node.max_sessions {
                continue;
            }
            let mesh_addr = match &c.mesh_addr {
                Some(a) if !a.trim().is_empty() => a.clone(),
                _ => {
                    if c.node.tailscale_ip.trim().is_empty() {
                        continue;
                    }
                    format_host_port(&c.node.tailscale_ip, mesh_port)
                }
            };

            let avail_i64 = i64::try_from(c.node.avail_ram_mb).unwrap_or(0);
            let headroom_mb = avail_i64.saturating_sub(projected_i64);
            if headroom_mb < reserve_i64 {
                continue;
            }

            let capsule_bonus = if c.routable_profiles_for_harness > 0 {
                2000 + i64::from(c.routable_profiles_for_harness.min(5)) * 200
            } else {
                0
            };
            let warm_bonus = if c.warm_repo { 1500 } else { 0 };
            let session_penalty = i64::from(c.node.active_sessions) * 250;
            let score = headroom_mb
                .saturating_add(capsule_bonus)
                .saturating_add(warm_bonus)
                .saturating_sub(session_penalty);

            ranked.push(ScheduledNode {
                node_id: c.node.node_id.clone(),
                hostname: c.node.hostname.clone(),
                mesh_addr,
                score,
                headroom_mb,
                warm_repo: c.warm_repo,
                routable_profiles_for_harness: c.routable_profiles_for_harness,
            });
        }

        ranked.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.headroom_mb.cmp(&a.headroom_mb))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        ranked
    }

    pub fn pick_best(
        candidates: &[NodeCandidate],
        harness: HarnessKind,
        mcp_est_mb: u64,
        guard_cfg: &GuardConfig,
        mesh_port: u16,
        preferred_node: Option<&str>,
    ) -> Option<ScheduledNode> {
        Self::rank_candidates(
            candidates,
            harness,
            mcp_est_mb,
            guard_cfg,
            mesh_port,
            preferred_node,
        )
        .into_iter()
        .next()
    }
}

/// Assemble `NodeCandidate` entries from SQLite node snapshots and provisioned profiles.
pub fn build_node_candidates(
    nodes: &[NodeSnapshot],
    profiles: &[LoginProfileRecord],
    harness: HarnessKind,
    exclude_node_id: Option<&str>,
    warm_node_ids: &HashSet<String>,
    override_addrs: &HashMap<String, String>,
) -> Vec<NodeCandidate> {
    let mut profile_counts: HashMap<&str, u32> = HashMap::new();
    for p in profiles {
        if p.harness == harness && p.state.is_routable() && p.active_leases < p.max_concurrent {
            *profile_counts.entry(p.node_id.as_str()).or_insert(0) += 1;
        }
    }

    nodes
        .iter()
        .filter(|n| exclude_node_id != Some(n.node_id.as_str()))
        .map(|n| NodeCandidate {
            routable_profiles_for_harness: profile_counts
                .get(n.node_id.as_str())
                .copied()
                .unwrap_or(0),
            warm_repo: warm_node_ids.contains(&n.node_id),
            mesh_addr: override_addrs.get(&n.node_id).cloned(),
            node: n.clone(),
        })
        .collect()
}

fn format_host_port(ip: &str, port: u16) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(id: &str, avail: u64, active: u32, online: bool) -> NodeSnapshot {
        NodeSnapshot {
            node_id: id.into(),
            hostname: id.into(),
            magic_dns: format!("{id}.tail55b8e3.ts.net"),
            tailscale_ip: "100.100.100.10".into(),
            os: "linux".into(),
            total_ram_mb: 32_768,
            avail_ram_mb: avail,
            active_sessions: active,
            max_sessions: 4,
            status: if online {
                NodeStatus::Online
            } else {
                NodeStatus::Offline
            },
            last_heartbeat_at: 100,
        }
    }

    #[test]
    fn prefers_online_headroom_warm_repo_and_routable_capsules() {
        let cfg = GuardConfig::default();
        let candidates = vec![
            NodeCandidate {
                node: mk_node("vps-small", 1200, 0, true), // below 1024 reserve after 500 MB agy
                routable_profiles_for_harness: 3,
                warm_repo: true,
                mesh_addr: None,
            },
            NodeCandidate {
                node: mk_node("offline-big", 30_000, 0, false),
                routable_profiles_for_harness: 3,
                warm_repo: true,
                mesh_addr: None,
            },
            NodeCandidate {
                node: mk_node("vps-sg-1", 6000, 1, true),
                routable_profiles_for_harness: 0,
                warm_repo: false,
                mesh_addr: None,
            },
            NodeCandidate {
                node: mk_node("gmktec", 5800, 0, true),
                routable_profiles_for_harness: 2,
                warm_repo: true,
                mesh_addr: None,
            },
        ];

        let picked =
            DelegateScheduler::pick_best(&candidates, HarnessKind::Agy, 20, &cfg, 7420, None)
                .unwrap();
        assert_eq!(picked.node_id, "gmktec");
        assert!(picked.warm_repo);
        assert_eq!(picked.routable_profiles_for_harness, 2);
    }
}
