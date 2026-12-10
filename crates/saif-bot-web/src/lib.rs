//! Control Plane HTTP/WebSocket Server: embedded `wasm32` mobile-first PWA,
//! interactive `ApprovalBroker`, RFC 8291/8292 VAPID Web Push, and Telegram inline approvals.

pub mod approval;
pub mod assets;
pub mod runtime;
pub mod server;
pub mod telegram;
pub mod vapid;

pub use approval::{ApprovalBroker, ApprovalError};
pub use assets::{DASHBOARD_CSP, INDEX_HTML, MANIFEST_JSON, PWA_WASM_BYTES, SERVICE_WORKER_JS};
pub use runtime::{
    broadcast_inbox_snapshot, cancel_thread_turn, create_managed_thread,
    dispatch_outbound_notifications, ensure_thread_pty, handle_pty_input, handle_pty_resize,
    list_alive_pty_snapshots, pty_snapshot_for_thread, redact_pty_snapshot_msg,
    spawn_post_approval_executor, start_thread_turn, ManagedPty, MeshRuntimeCreds, RuntimeRegistry,
};
pub use server::{build_router, serve, WebConfig, WebError, WebState};
pub use telegram::{
    format_b2b_lead_handoff_message, spawn_long_poll_loop, TelegramApprovalAdapter, TelegramConfig,
    TelegramError,
};
pub use vapid::{encrypt_rfc8291_aes128gcm, VapidError, VapidKeys, VapidPushClient};
