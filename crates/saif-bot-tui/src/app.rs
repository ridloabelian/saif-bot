use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;
use saif_bot_core::rpc::TurnDeltaKind;
use saif_bot_core::{
    ApprovalKind, GitActionKind, InboxState, LoginProfileRecord, NodeSnapshot, NodeStatus,
    TerminalScreenBuffer, ThreadMode, ThreadSummary, WsServerEvent,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiPane {
    Inbox,
    Viewport,
    Diff,
    Approvals,
}

impl TuiPane {
    pub fn next(self) -> Self {
        match self {
            Self::Inbox => Self::Viewport,
            Self::Viewport => Self::Diff,
            Self::Diff => Self::Approvals,
            Self::Approvals => Self::Inbox,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Viewport => "Chat/PTY",
            Self::Diff => "Diff",
            Self::Approvals => "Approvals",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalItem {
    pub approval_id: String,
    pub thread_id: String,
    pub kind: ApprovalKind,
    pub summary: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiInputMode {
    Normal,
    Prompt,
    GitCommit,
    MoveNode,
    PtyRaw,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    None,
    Quit,
    Refresh,
    ToggleMode(ThreadMode),
    Approve(String),
    Deny(String),
    SwapProfile {
        thread_id: String,
        target_profile_id: String,
    },
    SendPrompt {
        thread_id: String,
        prompt: String,
    },
    CancelTurn(String),
    MoveThread {
        thread_id: String,
        target_node_id: String,
    },
    GitAction {
        thread_id: String,
        action: GitActionKind,
        message: Option<String>,
    },
    PtyInput {
        thread_id: String,
        bytes: Vec<u8>,
    },
}

/// Stateful pure-Rust TUI application model rendered via `ratatui`.
#[derive(Debug, Clone)]
pub struct TuiApp {
    pub threads: Vec<ThreadSummary>,
    pub profiles: Vec<LoginProfileRecord>,
    pub nodes: Vec<NodeSnapshot>,
    pub pending_approvals: Vec<PendingApprovalItem>,
    pub selected_idx: usize,
    pub active_pane: TuiPane,
    pub view_mode: ThreadMode,
    pub input_mode: TuiInputMode,
    pub input_buffer: String,
    pub transcripts: BTreeMap<String, Vec<String>>,
    pub terminal: TerminalScreenBuffer,
    pub diff_preview: String,
    pub status_banner: String,
}

impl Default for TuiApp {
    fn default() -> Self {
        Self {
            threads: Vec::new(),
            profiles: Vec::new(),
            nodes: Vec::new(),
            pending_approvals: Vec::new(),
            selected_idx: 0,
            active_pane: TuiPane::Inbox,
            view_mode: ThreadMode::Chat,
            input_mode: TuiInputMode::Normal,
            input_buffer: String::new(),
            transcripts: BTreeMap::new(),
            terminal: TerminalScreenBuffer::new(100, 30),
            diff_preview: String::new(),
            status_banner: "saif-bot TUI ready".to_string(),
        }
    }
}

impl TuiApp {
    pub fn selected_thread(&self) -> Option<&ThreadSummary> {
        self.threads.get(self.selected_idx)
    }

    pub fn sort_inbox(&mut self) {
        let rank = |s: InboxState| -> u8 {
            match s {
                InboxState::NeedsYou => 0,
                InboxState::Working => 1,
                InboxState::Done => 2,
                InboxState::Idle => 3,
            }
        };
        self.threads.sort_by(|a, b| {
            rank(a.inbox_state)
                .cmp(&rank(b.inbox_state))
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.thread_id.cmp(&b.thread_id))
        });
        if self.selected_idx >= self.threads.len() {
            self.selected_idx = self.threads.len().saturating_sub(1);
        }
    }

    pub fn apply_server_event(&mut self, ev: WsServerEvent) {
        match ev {
            WsServerEvent::InboxSnapshot { threads } => {
                self.threads = threads;
                self.sort_inbox();
            }
            WsServerEvent::TurnDelta {
                thread_id,
                kind,
                payload,
                ..
            } => {
                let prefix = match kind {
                    TurnDeltaKind::Text => "",
                    TurnDeltaKind::Thinking => "[thinking] ",
                    TurnDeltaKind::ToolCall => "[tool] ",
                    TurnDeltaKind::ToolResult => "[result] ",
                };
                let entry = self.transcripts.entry(thread_id).or_default();
                if kind == TurnDeltaKind::Text {
                    if let Some(last) = entry.last_mut() {
                        if !last.starts_with('[') {
                            last.push_str(&payload);
                            return;
                        }
                    }
                }
                entry.push(format!("{prefix}{payload}"));
            }
            WsServerEvent::PtySnapshot {
                cols,
                rows,
                scrollback_b64,
                ..
            } => {
                self.terminal = TerminalScreenBuffer::new(cols, rows);
                if let Some(raw) = decode_b64_lossy(&scrollback_b64) {
                    self.terminal.feed_text(&raw);
                }
            }
            WsServerEvent::PtyChunk { bytes_b64, .. } => {
                if let Some(raw) = decode_b64_lossy(&bytes_b64) {
                    self.terminal.feed_text(&raw);
                }
            }
            WsServerEvent::FallbackHandoff {
                thread_id,
                from_profile,
                to_profile,
                reason,
                ..
            } => {
                self.status_banner =
                    format!("Handoff [{thread_id}]: {from_profile} -> {to_profile} ({reason})");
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
                    self.pending_approvals.push(PendingApprovalItem {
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
                self.status_banner = match detail {
                    Some(msg) => format!("Approval {approval_id} ({thread_id}) {status}: {msg}"),
                    None => format!("Approval {approval_id} ({thread_id}) -> {status}"),
                };
            }
            WsServerEvent::GuardAdvisory {
                node_id,
                mem_available_mb,
                live_mcp_rss_mb,
                decision,
            } => {
                self.status_banner = format!(
                    "Guard [{node_id}]: {mem_available_mb} MiB free, MCP {live_mcp_rss_mb:.1} MiB ({decision})"
                );
            }
        }
    }

    pub fn handle_key(&mut self, code: KeyCode) -> TuiAction {
        if self.input_mode != TuiInputMode::Normal {
            return self.handle_input_mode_key(code);
        }
        match code {
            KeyCode::Char('q') | KeyCode::Esc => TuiAction::Quit,
            KeyCode::Tab => {
                self.active_pane = self.active_pane.next();
                TuiAction::None
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if !self.threads.is_empty() && self.selected_idx + 1 < self.threads.len() {
                    self.selected_idx += 1;
                }
                TuiAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_idx = self.selected_idx.saturating_sub(1);
                TuiAction::None
            }
            KeyCode::Char('t') => {
                self.view_mode = match self.view_mode {
                    ThreadMode::Chat => ThreadMode::Terminal,
                    ThreadMode::Terminal => ThreadMode::Chat,
                };
                self.status_banner = format!("Switched viewport mode to {}", self.view_mode);
                TuiAction::ToggleMode(self.view_mode)
            }
            KeyCode::Char('i') => {
                if self.selected_thread().is_some() {
                    self.input_buffer.clear();
                    match self.view_mode {
                        ThreadMode::Terminal => {
                            self.input_mode = TuiInputMode::PtyRaw;
                            self.status_banner =
                                "PTY input mode (Enter: send line, Esc: cancel)".to_string();
                        }
                        ThreadMode::Chat => {
                            self.input_mode = TuiInputMode::Prompt;
                            self.status_banner =
                                "Prompt mode (Enter: send, Esc: cancel)".to_string();
                        }
                    }
                }
                TuiAction::None
            }
            KeyCode::Char('x') => {
                if let Some(tid) = self.selected_thread().map(|t| t.thread_id.clone()) {
                    self.status_banner = format!("Cancel requested for {tid}");
                    TuiAction::CancelTurn(tid)
                } else {
                    TuiAction::None
                }
            }
            KeyCode::Char('c') => {
                if self.selected_thread().is_some() {
                    self.input_buffer.clear();
                    self.input_mode = TuiInputMode::GitCommit;
                    self.status_banner =
                        "Commit message mode (Enter: commit, Esc: cancel)".to_string();
                }
                TuiAction::None
            }
            KeyCode::Char('p') => {
                if let Some(tid) = self.selected_thread().map(|t| t.thread_id.clone()) {
                    self.status_banner = format!("Requested git push approval for {tid}");
                    TuiAction::GitAction {
                        thread_id: tid,
                        action: GitActionKind::Push,
                        message: None,
                    }
                } else {
                    TuiAction::None
                }
            }
            KeyCode::Char('m') => {
                if let Some(thr) = self.selected_thread().cloned() {
                    let prefill = self
                        .nodes
                        .iter()
                        .find(|n| n.node_id != thr.owner_node_id && n.status == NodeStatus::Online)
                        .or_else(|| self.nodes.iter().find(|n| n.node_id != thr.owner_node_id))
                        .map(|n| n.node_id.clone())
                        .unwrap_or_default();
                    self.input_buffer = prefill;
                    self.input_mode = TuiInputMode::MoveNode;
                    self.status_banner =
                        "Move Thread target node (Enter: request move, Esc: cancel)".to_string();
                }
                TuiAction::None
            }
            KeyCode::Char('a') => {
                if let Some(first) = self.pending_approvals.first().cloned() {
                    TuiAction::Approve(first.approval_id)
                } else {
                    self.status_banner = "No pending approvals".to_string();
                    TuiAction::None
                }
            }
            KeyCode::Char('d') => {
                if let Some(first) = self.pending_approvals.first().cloned() {
                    TuiAction::Deny(first.approval_id)
                } else {
                    self.status_banner = "No pending approvals".to_string();
                    TuiAction::None
                }
            }
            KeyCode::Char('s') => {
                if let Some(thr) = self.selected_thread() {
                    let cur = thr.active_profile_id.as_deref();
                    if let Some(next_p) = self
                        .profiles
                        .iter()
                        .find(|p| p.state.is_routable() && Some(p.profile_id.as_str()) != cur)
                    {
                        return TuiAction::SwapProfile {
                            thread_id: thr.thread_id.clone(),
                            target_profile_id: next_p.profile_id.clone(),
                        };
                    }
                    self.status_banner = "No alternate routable LoginProfile".to_string();
                }
                TuiAction::None
            }
            KeyCode::Char('r') => TuiAction::Refresh,
            _ => TuiAction::None,
        }
    }

    fn handle_input_mode_key(&mut self, code: KeyCode) -> TuiAction {
        match code {
            KeyCode::Esc => {
                self.input_mode = TuiInputMode::Normal;
                self.input_buffer.clear();
                self.status_banner = "Cancelled input".to_string();
                TuiAction::None
            }
            KeyCode::Backspace => {
                self.input_buffer.pop();
                TuiAction::None
            }
            KeyCode::Char(c) => {
                self.input_buffer.push(c);
                TuiAction::None
            }
            KeyCode::Enter => {
                let buf = std::mem::take(&mut self.input_buffer);
                let mode = self.input_mode;
                self.input_mode = TuiInputMode::Normal;
                let Some(thr) = self.selected_thread() else {
                    return TuiAction::None;
                };
                let tid = thr.thread_id.clone();
                match mode {
                    TuiInputMode::Prompt => {
                        if buf.trim().is_empty() {
                            TuiAction::None
                        } else {
                            TuiAction::SendPrompt {
                                thread_id: tid,
                                prompt: buf,
                            }
                        }
                    }
                    TuiInputMode::GitCommit => TuiAction::GitAction {
                        thread_id: tid,
                        action: GitActionKind::Commit,
                        message: if buf.trim().is_empty() {
                            None
                        } else {
                            Some(buf)
                        },
                    },
                    TuiInputMode::MoveNode => {
                        let target = buf.trim().to_string();
                        if target.is_empty() {
                            TuiAction::None
                        } else {
                            TuiAction::MoveThread {
                                thread_id: tid,
                                target_node_id: target,
                            }
                        }
                    }
                    TuiInputMode::PtyRaw => {
                        let mut bytes = buf.into_bytes();
                        bytes.push(b'\n');
                        TuiAction::PtyInput {
                            thread_id: tid,
                            bytes,
                        }
                    }
                    TuiInputMode::Normal => TuiAction::None,
                }
            }
            _ => TuiAction::None,
        }
    }

    pub fn render(&self, frame: &mut Frame<'_>) {
        let root_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(frame.area());

        // Top capsule & status bar
        let capsule_summary: String = if self.profiles.is_empty() {
            "(no capsules)".to_string()
        } else {
            self.profiles
                .iter()
                .map(|p| format!("{}[{}]", p.profile_id, p.state.as_str()))
                .collect::<Vec<_>>()
                .join("  ")
        };
        let header = Paragraph::new(Line::from(vec![
            Span::styled(
                " saif-bot ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "| Pane: {} | Mode: {} | Capsules: {}",
                self.active_pane.label(),
                self.view_mode,
                capsule_summary
            )),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" SAIF-Fleet Control Plane "),
        );
        frame.render_widget(header, root_chunks[0]);

        // Body split: Inbox (left) + Viewport/Diff/Approvals (right)
        let body_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(34), Constraint::Percentage(66)])
            .split(root_chunks[1]);

        let inbox_items: Vec<ListItem<'_>> = if self.threads.is_empty() {
            vec![ListItem::new("(no threads)")]
        } else {
            self.threads
                .iter()
                .enumerate()
                .map(|(idx, t)| {
                    let badge_color = match t.inbox_state {
                        InboxState::NeedsYou => Color::Yellow,
                        InboxState::Working => Color::Cyan,
                        InboxState::Done => Color::Green,
                        InboxState::Idle => Color::DarkGray,
                    };
                    let marker = if idx == self.selected_idx { ">" } else { " " };
                    let prof = t.active_profile_id.as_deref().unwrap_or("-");
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{marker} ")),
                        Span::styled(
                            format!("[{}]", t.inbox_state.as_str()),
                            Style::default().fg(badge_color),
                        ),
                        Span::raw(format!(" {} ({}/{})", t.title, t.harness, prof)),
                    ]))
                })
                .collect()
        };
        let inbox_border_style = if self.active_pane == TuiPane::Inbox {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        };
        let inbox_list = List::new(inbox_items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(inbox_border_style)
                .title(format!(" Inbox ({}) ", self.threads.len())),
        );
        frame.render_widget(inbox_list, body_chunks[0]);

        let (right_title, right_text) = match self.active_pane {
            TuiPane::Diff => (
                " Worktree Diff ".to_string(),
                if self.diff_preview.trim().is_empty() {
                    "(clean worktree)".to_string()
                } else {
                    self.diff_preview.clone()
                },
            ),
            TuiPane::Approvals => {
                let txt = if self.pending_approvals.is_empty() {
                    "(no pending approvals)".to_string()
                } else {
                    self.pending_approvals
                        .iter()
                        .map(|a| {
                            format!(
                                "[{}] {} ({}) -> {}",
                                a.approval_id, a.kind, a.thread_id, a.summary
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                (
                    format!(" Approvals ({}) ", self.pending_approvals.len()),
                    txt,
                )
            }
            _ => match self.view_mode {
                ThreadMode::Terminal => (
                    " Raw PTY Viewport ".to_string(),
                    self.terminal.render_lines().join("\n"),
                ),
                ThreadMode::Chat => {
                    let body = self
                        .selected_thread()
                        .and_then(|t| self.transcripts.get(&t.thread_id))
                        .map(|lines| lines.join("\n"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "(no transcript deltas yet)".to_string());
                    (" Chat Stream ".to_string(), body)
                }
            },
        };
        let right_pane = Paragraph::new(right_text)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(right_title));
        frame.render_widget(right_pane, body_chunks[1]);

        let footer_text = match self.input_mode {
            TuiInputMode::Normal => format!(
                "j/k:Move Tab:Pane t:Mode i:Input x:Cancel c:Commit p:Push m:Move s:Swap a/d:Apr({}) q:Quit | {}",
                self.pending_approvals.len(),
                self.status_banner
            ),
            TuiInputMode::Prompt => format!("Prompt> {}_  (Enter:Send, Esc:Cancel)", self.input_buffer),
            TuiInputMode::GitCommit => format!("CommitMsg> {}_  (Enter:Commit, Esc:Cancel)", self.input_buffer),
            TuiInputMode::MoveNode => format!("MoveToNode> {}_  (Enter:Request, Esc:Cancel)", self.input_buffer),
            TuiInputMode::PtyRaw => format!("PtyInput> {}_  (Enter:SendLine, Esc:Cancel)", self.input_buffer),
        };
        let footer = Paragraph::new(footer_text);
        frame.render_widget(footer, root_chunks[2]);
    }
}

fn decode_b64_lossy(raw: &str) -> Option<String> {
    // Minimal pure-Rust URL/Std base64 decode without extra crate coupling.
    let clean: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for chunk in chunks {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use saif_bot_core::{AccountState, HarnessKind};

    #[test]
    fn renders_needs_you_inbox_and_handles_toggles_and_approvals() {
        let mut app = TuiApp::default();
        app.profiles.push(LoginProfileRecord {
            profile_id: "agy-01".into(),
            harness: HarnessKind::Agy,
            label: "Primary".into(),
            node_id: "local".into(),
            capsule_dir: "/tmp".into(),
            priority_rank: 1,
            max_concurrent: 1,
            active_leases: 0,
            state: AccountState::Active,
            cooldown_until: None,
            last_error: None,
            updated_at: 100,
        });
        app.profiles.push(LoginProfileRecord {
            profile_id: "claude-01".into(),
            harness: HarnessKind::Claude,
            label: "Backup".into(),
            node_id: "local".into(),
            capsule_dir: "/tmp".into(),
            priority_rank: 2,
            max_concurrent: 1,
            active_leases: 0,
            state: AccountState::Active,
            cooldown_until: None,
            last_error: None,
            updated_at: 100,
        });

        app.apply_server_event(WsServerEvent::InboxSnapshot {
            threads: vec![
                ThreadSummary {
                    thread_id: "t1".into(),
                    title: "Idle Task".into(),
                    repo_root: "/repo".into(),
                    worktree_path: "/wt".into(),
                    branch_name: "saif/1".into(),
                    owner_node_id: "local".into(),
                    active_profile_id: Some("agy-01".into()),
                    harness: HarnessKind::Agy,
                    inbox_state: InboxState::Idle,
                    mode_preference: ThreadMode::Chat,
                    updated_at: 200,
                },
                ThreadSummary {
                    thread_id: "t2".into(),
                    title: "Auth Approval".into(),
                    repo_root: "/repo".into(),
                    worktree_path: "/wt".into(),
                    branch_name: "saif/2".into(),
                    owner_node_id: "local".into(),
                    active_profile_id: Some("agy-01".into()),
                    harness: HarnessKind::Agy,
                    inbox_state: InboxState::NeedsYou,
                    mode_preference: ThreadMode::Chat,
                    updated_at: 100,
                },
            ],
        });
        assert_eq!(app.threads[0].thread_id, "t2");

        app.apply_server_event(WsServerEvent::ApprovalRequired {
            approval_id: "apr-77".into(),
            thread_id: "t2".into(),
            kind: ApprovalKind::GitPush,
            summary: "Push saif/2".into(),
            expires_at: 9999999,
        });

        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| app.render(f)).unwrap();
        let buffer_str = format!("{:?}", terminal.backend().buffer());
        assert!(buffer_str.contains("needs_you"));
        assert!(buffer_str.contains("Auth Approval"));
        assert!(buffer_str.contains("agy-01"));

        assert_eq!(
            app.handle_key(KeyCode::Char('t')),
            TuiAction::ToggleMode(ThreadMode::Terminal)
        );
        assert_eq!(
            app.handle_key(KeyCode::Char('a')),
            TuiAction::Approve("apr-77".into())
        );
        assert_eq!(
            app.handle_key(KeyCode::Char('s')),
            TuiAction::SwapProfile {
                thread_id: "t2".into(),
                target_profile_id: "claude-01".into(),
            }
        );
        assert_eq!(app.handle_key(KeyCode::Char('q')), TuiAction::Quit);
    }

    #[test]
    fn handles_prompt_cancel_git_move_pty_and_approval_resolved() {
        let mut app = TuiApp::default();
        app.nodes.push(NodeSnapshot {
            node_id: "local".into(),
            hostname: "saif-group".into(),
            magic_dns: "saif-group.ts.net".into(),
            tailscale_ip: "100.85.55.67".into(),
            os: "linux".into(),
            total_ram_mb: 7623,
            avail_ram_mb: 5000,
            active_sessions: 0,
            max_sessions: 4,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        });
        app.nodes.push(NodeSnapshot {
            node_id: "gmktec".into(),
            hostname: "gmktec".into(),
            magic_dns: "gmktec.ts.net".into(),
            tailscale_ip: "100.101.211.85".into(),
            os: "linux".into(),
            total_ram_mb: 32768,
            avail_ram_mb: 24000,
            active_sessions: 0,
            max_sessions: 6,
            status: NodeStatus::Online,
            last_heartbeat_at: 100,
        });
        app.apply_server_event(WsServerEvent::InboxSnapshot {
            threads: vec![ThreadSummary {
                thread_id: "t-wave6".into(),
                title: "Wave 6 TUI".into(),
                repo_root: "/repo".into(),
                worktree_path: "/wt".into(),
                branch_name: "saif/w6".into(),
                owner_node_id: "local".into(),
                active_profile_id: Some("agy-01".into()),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Working,
                mode_preference: ThreadMode::Chat,
                updated_at: 200,
            }],
        });

        app.apply_server_event(WsServerEvent::ApprovalRequired {
            approval_id: "apr-w6".into(),
            thread_id: "t-wave6".into(),
            kind: ApprovalKind::GitPush,
            summary: "Push".into(),
            expires_at: 9999999,
        });
        assert_eq!(app.pending_approvals.len(), 1);
        app.apply_server_event(WsServerEvent::ApprovalResolved {
            approval_id: "apr-w6".into(),
            thread_id: "t-wave6".into(),
            status: "executed".into(),
            detail: Some("Pushed".into()),
        });
        assert!(app.pending_approvals.is_empty());

        // Prompt mode
        assert_eq!(app.handle_key(KeyCode::Char('i')), TuiAction::None);
        for c in "fix tests".chars() {
            assert_eq!(app.handle_key(KeyCode::Char(c)), TuiAction::None);
        }
        assert_eq!(
            app.handle_key(KeyCode::Enter),
            TuiAction::SendPrompt {
                thread_id: "t-wave6".into(),
                prompt: "fix tests".into(),
            }
        );

        // Cancel & push
        assert_eq!(
            app.handle_key(KeyCode::Char('x')),
            TuiAction::CancelTurn("t-wave6".into())
        );
        assert_eq!(
            app.handle_key(KeyCode::Char('p')),
            TuiAction::GitAction {
                thread_id: "t-wave6".into(),
                action: GitActionKind::Push,
                message: None,
            }
        );

        // Commit mode
        assert_eq!(app.handle_key(KeyCode::Char('c')), TuiAction::None);
        for c in "wip".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        assert_eq!(
            app.handle_key(KeyCode::Enter),
            TuiAction::GitAction {
                thread_id: "t-wave6".into(),
                action: GitActionKind::Commit,
                message: Some("wip".into()),
            }
        );

        // Move Thread prefill
        assert_eq!(app.handle_key(KeyCode::Char('m')), TuiAction::None);
        assert_eq!(app.input_buffer, "gmktec");
        assert_eq!(
            app.handle_key(KeyCode::Enter),
            TuiAction::MoveThread {
                thread_id: "t-wave6".into(),
                target_node_id: "gmktec".into(),
            }
        );

        // Terminal mode PtyRaw input
        assert_eq!(
            app.handle_key(KeyCode::Char('t')),
            TuiAction::ToggleMode(ThreadMode::Terminal)
        );
        assert_eq!(app.handle_key(KeyCode::Char('i')), TuiAction::None);
        for c in "ls".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        assert_eq!(
            app.handle_key(KeyCode::Enter),
            TuiAction::PtyInput {
                thread_id: "t-wave6".into(),
                bytes: b"ls\n".to_vec(),
            }
        );
    }
}
