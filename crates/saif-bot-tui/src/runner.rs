use crate::app::{PendingApprovalItem, TuiAction, TuiApp};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures_util::{SinkExt, StreamExt};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use saif_bot_core::{ApprovalDecision, WsClientFrame, WsServerEvent};
use saif_bot_git::collect_worktree_diff;
use saif_bot_vault::VaultStore;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Error)]
pub enum TuiError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("vault error: {0}")]
    Vault(#[from] saif_bot_vault::VaultError),
    #[error("WebSocket error: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
}

#[derive(Debug, Clone)]
pub struct TuiConnectConfig {
    pub ws_url: Option<String>,
    pub bearer_token: Option<String>,
    pub saif_bot_home: PathBuf,
}

struct TerminalRestoreGuard;

impl Drop for TerminalRestoreGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Run the interactive `ratatui` TUI attaching to local SQLite WAL and optional daemon WebSocket.
pub async fn run_tui(cfg: TuiConnectConfig) -> Result<(), TuiError> {
    let mut app = TuiApp::default();
    hydrate_from_vault(&cfg.saif_bot_home, &mut app)?;

    let mut ws_stream = if let Some(url) = &cfg.ws_url {
        let mut req = url.into_client_request()?;
        if let Some(tok) = &cfg.bearer_token {
            if let Ok(hdr_val) = format!("Bearer {tok}").parse() {
                req.headers_mut().insert("Authorization", hdr_val);
            }
        }
        let (stream, _) = tokio_tungstenite::connect_async(req).await?;
        Some(stream)
    } else {
        None
    };

    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let _guard = TerminalRestoreGuard;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    loop {
        terminal.draw(|f| app.render(f))?;

        if let Some(stream) = ws_stream.as_mut() {
            tokio::select! {
                ws_msg = stream.next() => {
                    if let Some(Ok(Message::Text(txt))) = ws_msg {
                        if let Ok(ev) = serde_json::from_str::<WsServerEvent>(&txt) {
                            app.apply_server_event(ev);
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            }
        }

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    let action = app.handle_key(key.code);
                    if apply_action(&cfg.saif_bot_home, &mut app, ws_stream.as_mut(), action)
                        .await?
                    {
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn apply_action(
    home: &Path,
    app: &mut TuiApp,
    ws: Option<
        &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    action: TuiAction,
) -> Result<bool, TuiError> {
    match action {
        TuiAction::Quit => return Ok(true),
        TuiAction::Refresh => {
            hydrate_from_vault(home, app)?;
            app.status_banner = "Refreshed from SQLite WAL".to_string();
        }
        TuiAction::Approve(id) => {
            if let Some(stream) = ws {
                let frame = WsClientFrame::ApprovalResolve {
                    approval_id: id.clone(),
                    decision: ApprovalDecision::Approve,
                };
                if let Ok(txt) = serde_json::to_string(&frame) {
                    let _ = stream.send(Message::Text(txt.into())).await;
                }
            } else if home.join("state.db").is_file() {
                let store = VaultStore::open(&home.join("state.db"))?;
                let _ = store.resolve_approval_request(&id, "approved", "tui", chrono_now());
            }
            app.pending_approvals.retain(|a| a.approval_id != id);
            app.status_banner = format!("Approved {id}");
        }
        TuiAction::Deny(id) => {
            if let Some(stream) = ws {
                let frame = WsClientFrame::ApprovalResolve {
                    approval_id: id.clone(),
                    decision: ApprovalDecision::Deny,
                };
                if let Ok(txt) = serde_json::to_string(&frame) {
                    let _ = stream.send(Message::Text(txt.into())).await;
                }
            } else if home.join("state.db").is_file() {
                let store = VaultStore::open(&home.join("state.db"))?;
                let _ = store.resolve_approval_request(&id, "denied", "tui", chrono_now());
            }
            app.pending_approvals.retain(|a| a.approval_id != id);
            app.status_banner = format!("Denied {id}");
        }
        TuiAction::SwapProfile {
            thread_id,
            target_profile_id,
        } => {
            if let Some(stream) = ws {
                let frame = WsClientFrame::ProfileSwap {
                    thread_id: thread_id.clone(),
                    target_profile_id: target_profile_id.clone(),
                };
                if let Ok(txt) = serde_json::to_string(&frame) {
                    let _ = stream.send(Message::Text(txt.into())).await;
                }
            }
            app.status_banner = format!("Requested hot-swap {thread_id} -> {target_profile_id}");
        }
        TuiAction::ToggleMode(mode) => {
            if home.join("state.db").is_file() {
                if let Some(thr) = app.selected_thread() {
                    let store = VaultStore::open(&home.join("state.db"))?;
                    let _ = store.update_thread_mode(&thr.thread_id, mode, chrono_now());
                }
            }
        }
        TuiAction::None => {}
    }
    Ok(false)
}

fn hydrate_from_vault(home: &Path, app: &mut TuiApp) -> Result<(), TuiError> {
    let db_path = home.join("state.db");
    if !db_path.is_file() {
        return Ok(());
    }
    let store = VaultStore::open(&db_path)?;
    app.threads = store
        .list_threads()?
        .into_iter()
        .map(|t| t.to_summary())
        .collect();
    app.sort_inbox();
    app.profiles = store.list_profiles()?;
    app.pending_approvals = store
        .list_approval_requests(Some("pending"))?
        .into_iter()
        .map(|a| PendingApprovalItem {
            approval_id: a.approval_id,
            thread_id: a.thread_id,
            kind: a.kind,
            summary: a.summary,
            expires_at: a.expires_at,
        })
        .collect();

    if let Some(sel) = app.selected_thread() {
        if let Ok((raw, _)) = collect_worktree_diff(Path::new(&sel.worktree_path)) {
            app.diff_preview = raw;
        }
    }
    Ok(())
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}
