//! Wave 1–2 Runtime: `SaifGuard` RAM/MCP admission control, multi-harness ACP/stream-json
//! adapters, persistent `portable-pty` multiplexer over Unix domain sockets, Inbox state
//! detector, and mid-turn account/harness fallback executor.

pub mod adapter;
pub mod fallback_runner;
pub mod guard;
pub mod harness_probe;
pub mod inbox;
pub mod mcp_audit;
pub mod meminfo;
pub mod pty_mux;

pub use adapter::{
    classify_error_text, parse_claude_stream_line, parse_codex_jsonl_line, run_acp_client_io,
    run_headless_agy_login, AcpStdioAdapter, AdapterError, AdapterEvent, ClaudeStreamAdapter,
    CodexExecAdapter, HarnessAdapter, HeadlessLoginResult, TurnOutput, TurnRequest,
};
pub use fallback_runner::{
    AdapterFactory, DefaultAdapterFactory, FallbackExecutionReport, FallbackExecutor,
    FallbackHandoffEvent, FallbackRunError, TurnCheckpoint,
};
pub use guard::{AdmissionDecision, GuardError, SaifGuard};
pub use harness_probe::{probe_local_binaries, BinaryProbe};
pub use inbox::{is_interactive_pty_prompt, InboxDetector, InboxSignals};
pub use mcp_audit::{
    build_advisories, classify_server_entry, inspect_live_mcp_processes,
    inspect_live_mcp_processes_from_proc, load_mcp_config, load_mcp_config_optional,
    parse_ps_mcp_processes, run_mcp_audit, run_mcp_audit_optional, ConfiguredMcpServer,
    LiveMcpProcess, McpAdvisory, McpAuditReport, McpAuditSummary, McpConfigReport, McpServerKind,
};
pub use meminfo::{parse_macos_memory, parse_proc_meminfo, read_host_memory, HostMemorySnapshot};
pub use pty_mux::{
    PtyEvent, PtyIpcClientMsg, PtyIpcServerMsg, PtySessionConfig, PtySocketClient, PtySocketServer,
    PtySupervisor,
};
