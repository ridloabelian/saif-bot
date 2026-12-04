//! Control Plane HTTP/WebSocket Server: embedded `wasm32` mobile-first PWA,
//! interactive `ApprovalBroker`, RFC 8291/8292 VAPID Web Push, and Telegram inline approvals.

pub mod approval;
pub mod assets;
pub mod server;
pub mod telegram;
pub mod vapid;

pub use approval::{ApprovalBroker, ApprovalError};
pub use assets::{DASHBOARD_CSP, INDEX_HTML, MANIFEST_JSON, PWA_WASM_BYTES, SERVICE_WORKER_JS};
pub use server::{build_router, serve, WebConfig, WebError, WebState};
pub use telegram::{spawn_long_poll_loop, TelegramApprovalAdapter, TelegramConfig, TelegramError};
pub use vapid::{encrypt_rfc8291_aes128gcm, VapidError, VapidKeys, VapidPushClient};
