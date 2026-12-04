use crate::error::MeshError;
use saif_bot_core::{NodeSnapshot, NodeStatus};
use saif_bot_runtime::HostMemorySnapshot;
use saif_bot_vault::VaultStore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscalePeerInfo {
    pub node_id: String,
    pub ts_id: String,
    pub hostname: String,
    pub magic_dns: String,
    pub tailscale_ip: String,
    pub all_ips: Vec<String>,
    pub os: String,
    pub online: bool,
    pub active: bool,
    pub relay: String,
    pub is_self: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleTopology {
    pub magic_dns_suffix: String,
    pub self_node: TailscalePeerInfo,
    pub peers: Vec<TailscalePeerInfo>,
}

#[derive(Debug, Deserialize)]
struct RawTailscaleStatus {
    #[serde(rename = "MagicDNSSuffix", default)]
    magic_dns_suffix: String,
    #[serde(rename = "Self")]
    self_node: RawTailscalePeer,
    #[serde(rename = "Peer", default)]
    peer: HashMap<String, RawTailscalePeer>,
}

#[derive(Debug, Deserialize)]
struct RawTailscalePeer {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "Online", default)]
    online: bool,
    #[serde(rename = "Active", default)]
    active: bool,
    #[serde(rename = "Relay", default)]
    relay: String,
}

/// Check if an IP address belongs to Tailscale CGNAT (`100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (b & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
        }
    }
}

/// Enforce PRD Invariant: bind only to Tailscale `tailscale0` IPs (`100.x.x.x` / `fd7a:...`),
/// or loopback (`127.0.0.1` / `::1`) when `allow_loopback_for_tests` is explicitly enabled.
pub fn validate_mesh_bind_addr(
    addr: SocketAddr,
    allow_loopback_for_tests: bool,
) -> Result<(), MeshError> {
    if addr.ip().is_unspecified() {
        return Err(MeshError::InvalidBindAddress {
            addr: addr.to_string(),
            reason: "wildcard bind (0.0.0.0 / ::) is strictly forbidden for mesh RPC".into(),
        });
    }
    if is_tailscale_ip(addr.ip()) {
        return Ok(());
    }
    if allow_loopback_for_tests && addr.ip().is_loopback() {
        return Ok(());
    }
    Err(MeshError::InvalidBindAddress {
        addr: addr.to_string(),
        reason: "address is not inside Tailscale 100.64.0.0/10 or fd7a:115c:a1e0::/48 range".into(),
    })
}

/// Parse live JSON output from `tailscale status --json` into a normalized fleet topology.
pub fn parse_tailscale_status_json(raw: &str) -> Result<TailscaleTopology, MeshError> {
    let parsed: RawTailscaleStatus = serde_json::from_str(raw)?;
    let suffix = parsed
        .magic_dns_suffix
        .trim()
        .trim_end_matches('.')
        .to_string();

    let mut used_ids: HashSet<String> = HashSet::new();
    let self_node = normalize_peer(&parsed.self_node, true, &mut used_ids);

    let mut raw_peers: Vec<RawTailscalePeer> = parsed.peer.into_values().collect();
    raw_peers.sort_by(|a, b| {
        a.host_name
            .to_ascii_lowercase()
            .cmp(&b.host_name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut peers = Vec::with_capacity(raw_peers.len());
    for raw_peer in &raw_peers {
        peers.push(normalize_peer(raw_peer, false, &mut used_ids));
    }

    Ok(TailscaleTopology {
        magic_dns_suffix: suffix,
        self_node,
        peers,
    })
}

fn normalize_peer(
    raw: &RawTailscalePeer,
    is_self: bool,
    used_ids: &mut HashSet<String>,
) -> TailscalePeerInfo {
    let base_id = sanitize_node_id(&raw.host_name, &raw.id);
    let node_id = if used_ids.insert(base_id.clone()) {
        base_id
    } else {
        let disambig: String = raw
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(6)
            .collect::<String>()
            .to_ascii_lowercase();
        let combined = if disambig.is_empty() {
            format!("{base_id}-dup")
        } else {
            format!("{base_id}-{disambig}")
        };
        used_ids.insert(combined.clone());
        combined
    };

    let preferred_ip = select_preferred_ip(&raw.tailscale_ips);
    let magic_dns = raw.dns_name.trim().trim_end_matches('.').to_string();

    TailscalePeerInfo {
        node_id,
        ts_id: raw.id.clone(),
        hostname: raw.host_name.clone(),
        magic_dns,
        tailscale_ip: preferred_ip,
        all_ips: raw.tailscale_ips.clone(),
        os: raw.os.clone(),
        online: raw.online,
        active: raw.active,
        relay: raw.relay.clone(),
        is_self,
    }
}

fn select_preferred_ip(ips: &[String]) -> String {
    if let Some(v4) = ips.iter().find(|s| {
        s.parse::<IpAddr>()
            .map(|ip| matches!(ip, IpAddr::V4(_)))
            .unwrap_or(false)
    }) {
        return v4.clone();
    }
    ips.first().cloned().unwrap_or_default()
}

fn sanitize_node_id(hostname: &str, fallback_id: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in hostname.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let clean = out.trim_matches('-').to_string();
    if !clean.is_empty() {
        clean
    } else if !fallback_id.trim().is_empty() {
        fallback_id.trim().to_ascii_lowercase()
    } else {
        "unknown-node".to_string()
    }
}

/// Execute `tailscale status --json` against the local Tailscale daemon.
pub fn discover_tailscale_topology() -> Result<TailscaleTopology, MeshError> {
    let output = Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .map_err(|e| MeshError::TailscaleCommandFailed(format!("failed running tailscale: {e}")))?;
    if !output.status.success() {
        return Err(MeshError::TailscaleCommandFailed(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_tailscale_status_json(&stdout)
}

/// Compute local node bind address `100.x.x.x:<port>` from discovered Tailscale self entry.
pub fn local_tailscale_bind_addr(
    topology: &TailscaleTopology,
    port: u16,
) -> Result<SocketAddr, MeshError> {
    let ip: IpAddr =
        topology
            .self_node
            .tailscale_ip
            .parse()
            .map_err(|_| MeshError::InvalidBindAddress {
                addr: topology.self_node.tailscale_ip.clone(),
                reason: "self Tailscale IP is missing or invalid".into(),
            })?;
    let addr = SocketAddr::new(ip, port);
    validate_mesh_bind_addr(addr, false)?;
    Ok(addr)
}

/// Persist discovered topology into SQLite `nodes`, preserving measured remote RAM/session metrics.
pub fn merge_discovered_nodes(
    store: &VaultStore,
    topology: &TailscaleTopology,
    self_mem: Option<&HostMemorySnapshot>,
    self_active_sessions: u32,
    self_max_sessions: u32,
    now_epoch: i64,
) -> Result<Vec<NodeSnapshot>, MeshError> {
    let existing: HashMap<String, NodeSnapshot> = store
        .list_nodes()?
        .into_iter()
        .map(|n| (n.node_id.clone(), n))
        .collect();

    let mut all_entries = Vec::with_capacity(1 + topology.peers.len());
    all_entries.push(&topology.self_node);
    all_entries.extend(topology.peers.iter());

    let mut merged = Vec::with_capacity(all_entries.len());
    for entry in all_entries {
        let prev = existing.get(&entry.node_id);
        let status = if entry.online {
            NodeStatus::Online
        } else {
            NodeStatus::Offline
        };

        let (total_ram_mb, avail_ram_mb, active_sessions, max_sessions) = if entry.is_self {
            match self_mem {
                Some(m) => (
                    m.total_mb(),
                    m.available_mb(),
                    self_active_sessions,
                    self_max_sessions.max(1),
                ),
                None => prev
                    .map(|p| {
                        (
                            p.total_ram_mb,
                            p.avail_ram_mb,
                            p.active_sessions,
                            p.max_sessions,
                        )
                    })
                    .unwrap_or((0, 0, self_active_sessions, self_max_sessions.max(1))),
            }
        } else {
            prev.map(|p| {
                (
                    p.total_ram_mb,
                    p.avail_ram_mb,
                    p.active_sessions,
                    p.max_sessions,
                )
            })
            .unwrap_or((0, 0, 0, 4))
        };

        let snap = NodeSnapshot {
            node_id: entry.node_id.clone(),
            hostname: entry.hostname.clone(),
            magic_dns: entry.magic_dns.clone(),
            tailscale_ip: entry.tailscale_ip.clone(),
            os: entry.os.clone(),
            total_ram_mb,
            avail_ram_mb,
            active_sessions,
            max_sessions,
            status,
            last_heartbeat_at: if entry.is_self || status == NodeStatus::Online {
                now_epoch
            } else {
                prev.map(|p| p.last_heartbeat_at).unwrap_or(now_epoch)
            },
        };
        store.upsert_node(&snap)?;
        merged.push(snap);
    }

    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_STATUS_JSON: &str = r#"{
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
            "peer-1": {
                "ID": "n5whvMdCRr11CNTRL",
                "HostName": "macmini",
                "DNSName": "macmini.tail55b8e3.ts.net.",
                "TailscaleIPs": ["fd7a:115c:a1e0::6635:cc10", "100.106.140.52"],
                "OS": "macOS",
                "Online": true,
                "Active": true,
                "Relay": "sin"
            },
            "peer-2": {
                "ID": "n999999999",
                "HostName": "Omarchy",
                "DNSName": "omarchy.tail55b8e3.ts.net.",
                "TailscaleIPs": ["100.115.177.88"],
                "OS": "linux",
                "Online": false,
                "Active": false,
                "Relay": ""
            }
        }
    }"#;

    #[test]
    fn parses_tailscale_status_normalizes_dns_and_validates_bind_addrs() {
        let topo = parse_tailscale_status_json(SAMPLE_STATUS_JSON).unwrap();
        assert_eq!(topo.magic_dns_suffix, "tail55b8e3.ts.net");
        assert_eq!(topo.self_node.node_id, "saif-group");
        assert_eq!(topo.self_node.magic_dns, "saif-group.tail55b8e3.ts.net");
        assert_eq!(topo.self_node.tailscale_ip, "100.85.55.67");
        assert_eq!(topo.peers.len(), 2);
        // Should prefer IPv4 over IPv6 even if IPv6 appears first
        let macmini = topo.peers.iter().find(|p| p.node_id == "macmini").unwrap();
        assert_eq!(macmini.tailscale_ip, "100.106.140.52");
        assert_eq!(
            local_tailscale_bind_addr(&topo, 7420).unwrap(),
            "100.85.55.67:7420".parse::<SocketAddr>().unwrap()
        );

        assert!(is_tailscale_ip("100.85.55.67".parse().unwrap()));
        assert!(is_tailscale_ip("fd7a:115c:a1e0::35:833c".parse().unwrap()));
        assert!(!is_tailscale_ip("192.168.1.10".parse().unwrap()));
        assert!(!is_tailscale_ip("0.0.0.0".parse().unwrap()));

        assert!(validate_mesh_bind_addr("0.0.0.0:7420".parse().unwrap(), true).is_err());
        assert!(validate_mesh_bind_addr("192.168.1.10:7420".parse().unwrap(), true).is_err());
        assert!(validate_mesh_bind_addr("127.0.0.1:7420".parse().unwrap(), false).is_err());
        assert!(validate_mesh_bind_addr("127.0.0.1:7420".parse().unwrap(), true).is_ok());
        assert!(validate_mesh_bind_addr("100.85.55.67:7420".parse().unwrap(), false).is_ok());
    }
}
