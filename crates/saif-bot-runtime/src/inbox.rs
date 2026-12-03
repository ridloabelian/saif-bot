use saif_bot_core::InboxState;
use serde::{Deserialize, Serialize};

const PROMPT_IDLE_THRESHOLD_MS: u64 = 2000;

/// Observed runtime signals used to classify a thread's operator Inbox attention state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxSignals {
    pub has_pending_approval: bool,
    pub auth_expired: bool,
    pub turn_running: bool,
    pub last_stop_reason: Option<String>,
    pub unread_completion: bool,
    pub pty_tail_line: String,
    pub pty_idle_ms: u64,
}

/// Deterministic classifier mapping runtime signals to `InboxState` (`NeedsYou`/`Working`/`Done`/`Idle`).
pub struct InboxDetector;

impl InboxDetector {
    pub fn classify(signals: &InboxSignals) -> InboxState {
        if signals.has_pending_approval
            || signals.auth_expired
            || is_interactive_pty_prompt(&signals.pty_tail_line, signals.pty_idle_ms)
        {
            return InboxState::NeedsYou;
        }

        if signals.turn_running {
            return InboxState::Working;
        }

        if signals.unread_completion || signals.last_stop_reason.as_deref() == Some("end_turn") {
            return InboxState::Done;
        }

        InboxState::Idle
    }
}

/// Detect an idle PTY prompt waiting on interactive operator input (e.g. `[y/N]`, `password:`).
pub fn is_interactive_pty_prompt(line: &str, idle_ms: u64) -> bool {
    if idle_ms < PROMPT_IDLE_THRESHOLD_MS {
        return false;
    }
    let lower = line.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower.contains("[y/n]")
        || lower.contains("(y/n)")
        || lower.contains("[yes/no]")
        || lower.ends_with("password:")
        || lower.ends_with("passphrase:")
        || lower.contains("approve [")
        || lower.contains("continue? (")
        || lower.contains("enter token:")
        || lower.contains("press enter")
        || lower.contains("https://accounts.google.com/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_four_inbox_states() {
        assert_eq!(
            InboxDetector::classify(&InboxSignals {
                has_pending_approval: true,
                turn_running: true,
                ..Default::default()
            }),
            InboxState::NeedsYou
        );
        assert_eq!(
            InboxDetector::classify(&InboxSignals {
                turn_running: true,
                pty_tail_line: "Continue? [y/N]".into(),
                pty_idle_ms: 2500,
                ..Default::default()
            }),
            InboxState::NeedsYou
        );
        assert_eq!(
            InboxDetector::classify(&InboxSignals {
                turn_running: true,
                pty_tail_line: "Continue? [y/N]".into(),
                pty_idle_ms: 500,
                ..Default::default()
            }),
            InboxState::Working
        );
        assert_eq!(
            InboxDetector::classify(&InboxSignals {
                last_stop_reason: Some("end_turn".into()),
                ..Default::default()
            }),
            InboxState::Done
        );
        assert_eq!(
            InboxDetector::classify(&InboxSignals::default()),
            InboxState::Idle
        );
    }
}
