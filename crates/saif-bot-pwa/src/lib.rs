//! Pure-Rust WebAssembly mobile-first PWA state engine (`wasm32-unknown-unknown`) sharing
//! `saif-bot-core` wire types (`WsServerEvent`, `TerminalScreenBuffer`, `InboxState`).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use saif_bot_core::rpc::TurnDeltaKind;
use saif_bot_core::{
    format_resize_frame, ApprovalKind, InboxState, TerminalScreenBuffer, ThreadMode, ThreadSummary,
    WsServerEvent,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

const MAX_TRANSCRIPT_ITEMS: usize = 250;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PwaTab {
    #[default]
    Inbox,
    Chat,
    Terminal,
    Diff,
    Capsules,
    Approvals,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub thread_id: String,
    pub kind: ApprovalKind,
    pub summary: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptItem {
    pub kind: String,
    pub text: String,
    pub mergeable: bool,
}

/// Pure-Rust reactive PWA state serialized to JSON over the linear-memory WASM ABI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PwaUiState {
    pub active_tab: PwaTab,
    pub selected_thread_id: Option<String>,
    pub view_mode: ThreadMode,
    pub threads: Vec<ThreadSummary>,
    pub transcripts: BTreeMap<String, Vec<TranscriptItem>>,
    pub pending_approvals: Vec<PendingApprovalView>,
    pub handoff_banner: Option<String>,
    pub guard_banner: Option<String>,
    pub terminal: TerminalScreenBuffer,
    pub terminals: BTreeMap<String, TerminalScreenBuffer>,
}

impl Default for PwaUiState {
    fn default() -> Self {
        Self {
            active_tab: PwaTab::Inbox,
            selected_thread_id: None,
            view_mode: ThreadMode::Chat,
            threads: Vec::new(),
            transcripts: BTreeMap::new(),
            pending_approvals: Vec::new(),
            handoff_banner: None,
            guard_banner: None,
            terminal: TerminalScreenBuffer::new(80, 24),
            terminals: BTreeMap::new(),
        }
    }
}

impl PwaUiState {
    /// Apply one `WsServerEvent` JSON string emitted by `saif-bot-web` `/ws`.
    pub fn apply_event_json(&mut self, raw: &str) -> Result<(), String> {
        let ev: WsServerEvent = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        self.apply_event(ev);
        Ok(())
    }

    /// Apply a parsed `WsServerEvent`, sorting Inbox with `NeedsYou` first.
    pub fn apply_event(&mut self, ev: WsServerEvent) {
        match ev {
            WsServerEvent::InboxSnapshot { mut threads } => {
                sort_threads_by_attention(&mut threads);
                if self.selected_thread_id.is_none() {
                    if let Some(first) = threads.first() {
                        self.select_thread(&first.thread_id);
                    }
                }
                self.threads = threads;
            }
            WsServerEvent::TurnDelta {
                thread_id,
                kind,
                payload,
                ..
            } => {
                self.push_transcript(&thread_id, kind, &payload);
            }
            WsServerEvent::PtySnapshot {
                thread_id,
                cols,
                rows,
                scrollback_b64,
            } => {
                let mut buf = TerminalScreenBuffer::new(cols, rows);
                if let Ok(bytes) = BASE64.decode(scrollback_b64.as_bytes()) {
                    let text = String::from_utf8_lossy(&bytes);
                    buf.feed_text(&text);
                }
                if self.selected_thread_id.is_none() {
                    self.selected_thread_id = Some(thread_id.clone());
                }
                if self.selected_thread_id.as_deref() == Some(&thread_id) {
                    self.terminal = buf.clone();
                }
                self.terminals.insert(thread_id, buf);
            }
            WsServerEvent::PtyChunk {
                thread_id,
                bytes_b64,
            } => {
                if self.selected_thread_id.is_none() {
                    self.selected_thread_id = Some(thread_id.clone());
                }
                if let Ok(bytes) = BASE64.decode(bytes_b64.as_bytes()) {
                    let text = String::from_utf8_lossy(&bytes);
                    let buf = self
                        .terminals
                        .entry(thread_id.clone())
                        .or_insert_with(|| TerminalScreenBuffer::new(80, 24));
                    buf.feed_text(&text);
                    if self.selected_thread_id.as_deref() == Some(&thread_id) {
                        self.terminal = buf.clone();
                    }
                }
            }
            WsServerEvent::FallbackHandoff {
                thread_id,
                from_profile,
                to_profile,
                reason,
                ..
            } => {
                let banner =
                    format!("Handoff [{thread_id}]: {from_profile} -> {to_profile} ({reason})");
                self.handoff_banner = Some(banner.clone());
                self.push_raw_transcript(&thread_id, "handoff", banner, false);
            }
            WsServerEvent::ApprovalRequired {
                approval_id,
                thread_id,
                kind,
                summary,
                expires_at,
            } => {
                if !self
                    .pending_approvals
                    .iter()
                    .any(|a| a.approval_id == approval_id)
                {
                    self.pending_approvals.push(PendingApprovalView {
                        approval_id,
                        thread_id,
                        kind,
                        summary,
                        expires_at,
                    });
                }
            }
            WsServerEvent::ApprovalResolved {
                approval_id,
                thread_id,
                status,
                detail,
            } => {
                self.pending_approvals
                    .retain(|a| a.approval_id != approval_id);
                let banner = match &detail {
                    Some(msg) => format!("Approval {approval_id} ({status}): {msg}"),
                    None => format!("Approval {approval_id} -> {status}"),
                };
                self.handoff_banner = Some(banner.clone());
                if detail.is_some() {
                    self.push_raw_transcript(&thread_id, "approval", banner, false);
                }
            }
            WsServerEvent::GuardAdvisory {
                node_id,
                mem_available_mb,
                live_mcp_rss_mb,
                decision,
            } => {
                self.guard_banner = Some(format!(
                    "[{node_id}] {mem_available_mb} MiB avail, MCP {live_mcp_rss_mb:.1} MiB ({decision})"
                ));
            }
        }
    }

    pub fn select_thread(&mut self, thread_id: &str) {
        let trimmed = thread_id.trim();
        if trimmed.is_empty() {
            return;
        }
        self.selected_thread_id = Some(trimmed.to_string());
        self.terminal =
            self.terminals.get(trimmed).cloned().unwrap_or_else(|| {
                TerminalScreenBuffer::new(self.terminal.cols, self.terminal.rows)
            });
    }

    pub fn feed_pty(&mut self, text: &str) -> Vec<String> {
        self.terminal.feed_text(text);
        if let Some(tid) = &self.selected_thread_id {
            self.terminals.insert(tid.clone(), self.terminal.clone());
        }
        self.terminal.render_lines()
    }

    pub fn resize_terminal(&mut self, cols: u16, rows: u16) -> String {
        self.terminal.resize(cols, rows);
        if let Some(tid) = &self.selected_thread_id {
            self.terminals.insert(tid.clone(), self.terminal.clone());
        }
        format_resize_frame(cols, rows)
    }

    pub fn toggle_mode(&mut self) -> ThreadMode {
        self.view_mode = match self.view_mode {
            ThreadMode::Chat => {
                self.active_tab = PwaTab::Terminal;
                ThreadMode::Terminal
            }
            ThreadMode::Terminal => {
                self.active_tab = PwaTab::Chat;
                ThreadMode::Chat
            }
        };
        self.view_mode
    }

    pub fn render_state_json(&self) -> String {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            active_tab: PwaTab,
            selected_thread_id: &'a Option<String>,
            view_mode: ThreadMode,
            threads: &'a [ThreadSummary],
            transcript: Vec<&'a TranscriptItem>,
            pending_approvals: &'a [PendingApprovalView],
            handoff_banner: &'a Option<String>,
            guard_banner: &'a Option<String>,
            terminal_lines: Vec<String>,
            terminal_cols: u16,
            terminal_rows: u16,
        }

        let transcript = self
            .selected_thread_id
            .as_ref()
            .and_then(|id| self.transcripts.get(id))
            .map(|items| items.iter().collect())
            .unwrap_or_default();

        let snap = Snapshot {
            active_tab: self.active_tab,
            selected_thread_id: &self.selected_thread_id,
            view_mode: self.view_mode,
            threads: &self.threads,
            transcript,
            pending_approvals: &self.pending_approvals,
            handoff_banner: &self.handoff_banner,
            guard_banner: &self.guard_banner,
            terminal_lines: self.terminal.render_lines(),
            terminal_cols: self.terminal.cols,
            terminal_rows: self.terminal.rows,
        };
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }

    fn push_transcript(&mut self, thread_id: &str, kind: TurnDeltaKind, payload: &str) {
        let (kind_str, mergeable) = match kind {
            TurnDeltaKind::Text => ("text", true),
            TurnDeltaKind::Thinking => ("thinking", true),
            TurnDeltaKind::ToolCall => ("tool_call", false),
            TurnDeltaKind::ToolResult => ("tool_result", false),
        };
        self.push_raw_transcript(thread_id, kind_str, payload.to_string(), mergeable);
    }

    fn push_raw_transcript(
        &mut self,
        thread_id: &str,
        kind: &str,
        payload: String,
        mergeable: bool,
    ) {
        let entry = self.transcripts.entry(thread_id.to_string()).or_default();
        if mergeable {
            if let Some(last) = entry.last_mut() {
                if last.mergeable && last.kind == kind {
                    last.text.push_str(&payload);
                    return;
                }
            }
        }
        if entry.len() >= MAX_TRANSCRIPT_ITEMS {
            entry.remove(0);
        }
        entry.push(TranscriptItem {
            kind: kind.to_string(),
            text: payload,
            mergeable,
        });
    }
}

fn sort_threads_by_attention(threads: &mut [ThreadSummary]) {
    let rank = |s: InboxState| -> u8 {
        match s {
            InboxState::NeedsYou => 0,
            InboxState::Working => 1,
            InboxState::Done => 2,
            InboxState::Idle => 3,
        }
    };
    threads.sort_by(|a, b| {
        rank(a.inbox_state)
            .cmp(&rank(b.inbox_state))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.thread_id.cmp(&b.thread_id))
    });
}

#[derive(Default)]
struct WasmRuntime {
    ui: PwaUiState,
    last_output: Vec<u8>,
}

fn runtime_cell() -> &'static Mutex<WasmRuntime> {
    static RT: OnceLock<Mutex<WasmRuntime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(WasmRuntime::default()))
}

/// Touch runtime cell on non-wasm targets so host tests/clippy keep zero dead-code warnings.
pub fn init_host_runtime() -> usize {
    runtime_cell()
        .lock()
        .map(|rt| usize::from(rt.ui.terminal.cols) + rt.last_output.len())
        .unwrap_or(0)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` must have been allocated by `saif_pwa_alloc` with identical `cap` and not yet freed.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn saif_pwa_dealloc(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        // SAFETY: Caller guarantees ownership matches `saif_pwa_alloc(cap)`.
        drop(unsafe { Vec::from_raw_parts(ptr, 0, cap) });
    }
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_init() -> u32 {
    if let Ok(mut rt) = runtime_cell().lock() {
        *rt = WasmRuntime::default();
        return 1;
    }
    0
}

/// # Safety
/// `ptr` must point to `len` readable bytes in WASM linear memory.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn saif_pwa_apply_event(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees valid `[ptr .. ptr + len]` linear memory slice.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let text = String::from_utf8_lossy(slice);
    let Ok(mut rt) = runtime_cell().lock() else {
        return 0;
    };
    if rt.ui.apply_event_json(&text).is_ok() {
        rt.last_output = rt.ui.render_state_json().into_bytes();
        rt.last_output.len()
    } else {
        0
    }
}

/// # Safety
/// `ptr` must point to `len` readable bytes in WASM linear memory.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn saif_pwa_feed_pty(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees valid `[ptr .. ptr + len]` linear memory slice.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let text = String::from_utf8_lossy(slice);
    let Ok(mut rt) = runtime_cell().lock() else {
        return 0;
    };
    let lines = rt.ui.feed_pty(&text);
    rt.last_output = serde_json::to_vec(&lines).unwrap_or_default();
    rt.last_output.len()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_resize(cols: u16, rows: u16) -> usize {
    let Ok(mut rt) = runtime_cell().lock() else {
        return 0;
    };
    let frame = rt.ui.resize_terminal(cols, rows);
    rt.last_output = frame.into_bytes();
    rt.last_output.len()
}

/// # Safety
/// `ptr` must point to `len` readable bytes in WASM linear memory.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn saif_pwa_select_thread(ptr: *const u8, len: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees valid `[ptr .. ptr + len]` linear memory slice.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let tid = String::from_utf8_lossy(slice);
    let Ok(mut rt) = runtime_cell().lock() else {
        return 0;
    };
    rt.ui.select_thread(&tid);
    rt.last_output = rt.ui.render_state_json().into_bytes();
    rt.last_output.len()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_render_state() -> usize {
    let Ok(mut rt) = runtime_cell().lock() else {
        return 0;
    };
    rt.last_output = rt.ui.render_state_json().into_bytes();
    rt.last_output.len()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_output_ptr() -> *const u8 {
    let Ok(rt) = runtime_cell().lock() else {
        return std::ptr::null();
    };
    rt.last_output.as_ptr()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn saif_pwa_output_len() -> usize {
    let Ok(rt) = runtime_cell().lock() else {
        return 0;
    };
    rt.last_output.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use saif_bot_core::HarnessKind;

    fn mk_thread(id: &str, inbox: InboxState, updated_at: i64) -> ThreadSummary {
        ThreadSummary {
            thread_id: id.into(),
            title: id.into(),
            repo_root: "/repo".into(),
            worktree_path: "/wt".into(),
            branch_name: "saif/demo".into(),
            owner_node_id: "local".into(),
            active_profile_id: Some("agy-01".into()),
            harness: HarnessKind::Agy,
            inbox_state: inbox,
            mode_preference: ThreadMode::Chat,
            updated_at,
        }
    }

    #[test]
    fn sorts_needs_you_first_merges_deltas_and_decodes_pty_chunks() {
        let mut ui = PwaUiState::default();
        assert_eq!(init_host_runtime(), 80);

        let snap = WsServerEvent::InboxSnapshot {
            threads: vec![
                mk_thread("t-idle", InboxState::Idle, 500),
                mk_thread("t-work", InboxState::Working, 400),
                mk_thread("t-need", InboxState::NeedsYou, 100),
            ],
        };
        ui.apply_event_json(&serde_json::to_string(&snap).unwrap())
            .unwrap();
        assert_eq!(ui.threads[0].thread_id, "t-need");
        assert_eq!(ui.selected_thread_id.as_deref(), Some("t-need"));

        ui.apply_event(WsServerEvent::TurnDelta {
            thread_id: "t-need".into(),
            turn_id: "turn-1".into(),
            kind: TurnDeltaKind::Text,
            payload: "Part A ".into(),
        });
        ui.apply_event(WsServerEvent::TurnDelta {
            thread_id: "t-need".into(),
            turn_id: "turn-1".into(),
            kind: TurnDeltaKind::Text,
            payload: "Part B".into(),
        });
        assert_eq!(ui.transcripts["t-need"][0].text, "Part A Part B");

        let chunk = BASE64.encode(b"hello\x1b[32m pwa\r\n");
        ui.apply_event(WsServerEvent::PtyChunk {
            thread_id: "t-need".into(),
            bytes_b64: chunk,
        });
        assert_eq!(ui.terminal.render_lines()[0], "hello pwa");

        assert_eq!(ui.toggle_mode(), ThreadMode::Terminal);
        assert_eq!(ui.active_tab, PwaTab::Terminal);
        assert_eq!(ui.resize_terminal(100, 30), "\x1b[RESIZE:100;30]");
        assert!(ui.render_state_json().contains("t-need"));
    }

    #[test]
    fn isolates_pty_buffers_per_thread_and_clears_resolved_approvals() {
        let mut ui = PwaUiState::default();
        ui.apply_event(WsServerEvent::InboxSnapshot {
            threads: vec![
                mk_thread("t-one", InboxState::Working, 200),
                mk_thread("t-two", InboxState::Idle, 100),
            ],
        });
        assert_eq!(ui.selected_thread_id.as_deref(), Some("t-one"));

        ui.apply_event(WsServerEvent::PtyChunk {
            thread_id: "t-one".into(),
            bytes_b64: BASE64.encode(b"ONE_OUTPUT\r\n"),
        });
        ui.apply_event(WsServerEvent::PtyChunk {
            thread_id: "t-two".into(),
            bytes_b64: BASE64.encode(b"TWO_OUTPUT\r\n"),
        });
        assert_eq!(ui.terminal.render_lines()[0], "ONE_OUTPUT");

        ui.select_thread("t-two");
        assert_eq!(ui.selected_thread_id.as_deref(), Some("t-two"));
        assert_eq!(ui.terminal.render_lines()[0], "TWO_OUTPUT");

        ui.apply_event(WsServerEvent::ApprovalRequired {
            approval_id: "apr-1".into(),
            thread_id: "t-two".into(),
            kind: ApprovalKind::GitPush,
            summary: "Push".into(),
            expires_at: 9999,
        });
        assert_eq!(ui.pending_approvals.len(), 1);
        ui.apply_event(WsServerEvent::ApprovalResolved {
            approval_id: "apr-1".into(),
            thread_id: "t-two".into(),
            status: "executed".into(),
            detail: Some("Pushed branch".into()),
        });
        assert!(ui.pending_approvals.is_empty());
        assert_eq!(ui.transcripts["t-two"][0].kind, "approval");
    }
}
