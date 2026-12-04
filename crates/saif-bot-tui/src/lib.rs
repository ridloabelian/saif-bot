//! Native `ratatui` + `crossterm` SSH Terminal UI for `saif-bot`.

pub mod app;
pub mod runner;

pub use app::{PendingApprovalItem, TuiAction, TuiApp, TuiPane};
pub use runner::{run_tui, TuiConnectConfig, TuiError};
