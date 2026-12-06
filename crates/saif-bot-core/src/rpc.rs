use crate::domain::{ApprovalDecision, ApprovalKind, HarnessKind, ThreadSummary};
use serde::{Deserialize, Serialize};

/// Line-anchored code review comment attached to a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffAnnotationPayload {
    pub file_path: String,
    pub hunk_header: String,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub comment: String,
}

/// Supported git workflow actions triggered from PWA/TUI surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitActionKind {
    Commit,
    Push,
    Pr,
}

/// Frames sent from PWA, TUI, or future native clients to the `saif-bot` daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientFrame {
    #[serde(rename = "thread.create")]
    ThreadCreate {
        repo_root: String,
        title: String,
        harness: HarnessKind,
        profile_id: Option<String>,
    },
    #[serde(rename = "turn.send")]
    TurnSend {
        thread_id: String,
        prompt: String,
        #[serde(default)]
        annotations: Vec<DiffAnnotationPayload>,
    },
    #[serde(rename = "turn.cancel")]
    TurnCancel { thread_id: String },
    #[serde(rename = "pty.input")]
    PtyInput {
        thread_id: String,
        bytes_b64: String,
    },
    #[serde(rename = "pty.resize")]
    PtyResize {
        thread_id: String,
        cols: u16,
        rows: u16,
    },
    #[serde(rename = "profile.swap")]
    ProfileSwap {
        thread_id: String,
        target_profile_id: String,
    },
    #[serde(rename = "approval.resolve")]
    ApprovalResolve {
        approval_id: String,
        decision: ApprovalDecision,
    },
    #[serde(rename = "thread.move")]
    ThreadMove {
        thread_id: String,
        target_node_id: String,
    },
    #[serde(rename = "git.action")]
    GitAction {
        thread_id: String,
        action: GitActionKind,
        message: Option<String>,
    },
}

/// Delta classification emitted during an active agent turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnDeltaKind {
    Text,
    Thinking,
    ToolCall,
    ToolResult,
}

/// Events streamed from the `saif-bot` daemon to attached surfaces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerEvent {
    #[serde(rename = "inbox.snapshot")]
    InboxSnapshot { threads: Vec<ThreadSummary> },
    #[serde(rename = "turn.delta")]
    TurnDelta {
        thread_id: String,
        turn_id: String,
        kind: TurnDeltaKind,
        payload: String,
    },
    #[serde(rename = "pty.snapshot")]
    PtySnapshot {
        thread_id: String,
        cols: u16,
        rows: u16,
        scrollback_b64: String,
    },
    #[serde(rename = "pty.chunk")]
    PtyChunk {
        thread_id: String,
        bytes_b64: String,
    },
    #[serde(rename = "fallback.handoff")]
    FallbackHandoff {
        thread_id: String,
        from_profile: String,
        to_profile: String,
        reason: String,
        cooldown_until: Option<i64>,
    },
    #[serde(rename = "approval.required")]
    ApprovalRequired {
        approval_id: String,
        thread_id: String,
        kind: ApprovalKind,
        summary: String,
        expires_at: i64,
    },
    #[serde(rename = "approval.resolved")]
    ApprovalResolved {
        approval_id: String,
        thread_id: String,
        status: String,
        detail: Option<String>,
    },
    #[serde(rename = "guard.advisory")]
    GuardAdvisory {
        node_id: String,
        mem_available_mb: u64,
        live_mcp_rss_mb: f64,
        decision: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_frames_roundtrip_wire_tags() {
        let frame = WsClientFrame::ApprovalResolve {
            approval_id: "apr-1".into(),
            decision: ApprovalDecision::Approve,
        };
        let raw = serde_json::to_string(&frame).unwrap();
        assert!(raw.contains("\"type\":\"approval.resolve\""));
        let decoded: WsClientFrame = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, frame);

        let ev = WsServerEvent::FallbackHandoff {
            thread_id: "thr-1".into(),
            from_profile: "agy-01".into(),
            to_profile: "agy-02".into(),
            reason: "429".into(),
            cooldown_until: Some(1800000000),
        };
        let ev_raw = serde_json::to_string(&ev).unwrap();
        assert!(ev_raw.contains("\"type\":\"fallback.handoff\""));
        let ev_dec: WsServerEvent = serde_json::from_str(&ev_raw).unwrap();
        assert_eq!(ev_dec, ev);

        let res_ev = WsServerEvent::ApprovalResolved {
            approval_id: "apr-1".into(),
            thread_id: "thr-1".into(),
            status: "executed".into(),
            detail: Some("pushed origin".into()),
        };
        let res_raw = serde_json::to_string(&res_ev).unwrap();
        assert!(res_raw.contains("\"type\":\"approval.resolved\""));
        let res_dec: WsServerEvent = serde_json::from_str(&res_raw).unwrap();
        assert_eq!(res_dec, res_ev);
    }
}
