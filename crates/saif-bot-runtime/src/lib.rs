//! Wave 1 Runtime Guard & Probing: `/proc/meminfo` reader, pure-Rust MCP RSS auditor,
//! `SaifGuard` admission control, and host binary probing.

pub mod guard;
pub mod harness_probe;
pub mod mcp_audit;
pub mod meminfo;

pub use guard::{AdmissionDecision, GuardError, SaifGuard};
pub use harness_probe::{probe_local_binaries, BinaryProbe};
pub use mcp_audit::{
    build_advisories, classify_server_entry, inspect_live_mcp_processes,
    inspect_live_mcp_processes_from_proc, load_mcp_config, load_mcp_config_optional, run_mcp_audit,
    run_mcp_audit_optional, ConfiguredMcpServer, LiveMcpProcess, McpAdvisory, McpAuditReport,
    McpAuditSummary, McpConfigReport, McpServerKind,
};
pub use meminfo::{parse_proc_meminfo, read_host_memory, HostMemorySnapshot};
