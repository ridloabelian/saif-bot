use crate::approval::ApprovalBroker;
use chrono::Utc;
use reqwest::Client;
use saif_bot_core::{redact_sensitive_text, ApprovalDecision, InboxState};
use saif_bot_vault::{ApprovalRequestRecord, VaultStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Error)]
pub enum TelegramError {
    #[error("Telegram HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Telegram API returned error: {0}")]
    Api(String),
    #[error("unauthorized Telegram chat_id: {0}")]
    UnauthorizedChat(i64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub allowed_chat_ids: Vec<i64>,
    pub api_base_url: String,
}

impl TelegramConfig {
    pub fn new(bot_token: String, allowed_chat_ids: Vec<i64>) -> Self {
        Self {
            bot_token,
            allowed_chat_ids,
            api_base_url: "https://api.telegram.org".to_string(),
        }
    }

    pub fn is_allowed_chat(&self, chat_id: i64) -> bool {
        self.allowed_chat_ids.contains(&chat_id)
    }
}

/// Telegram Bot API client & update handler rendering inline `[Approve]` / `[Deny]` cards.
#[derive(Debug, Clone)]
pub struct TelegramApprovalAdapter {
    http: Client,
    cfg: TelegramConfig,
}

impl TelegramApprovalAdapter {
    pub fn new(cfg: TelegramConfig) -> Result<Self, TelegramError> {
        let http = Client::builder().build()?;
        Ok(Self { http, cfg })
    }

    pub fn config(&self) -> &TelegramConfig {
        &self.cfg
    }

    fn endpoint(&self, method: &str) -> String {
        let base = self.cfg.api_base_url.trim_end_matches('/');
        format!("{base}/bot{}/{method}", self.cfg.bot_token)
    }

    /// Send an approval card with redacted summary & inline keyboard buttons (`approve:` / `deny:`).
    pub async fn send_approval_card(
        &self,
        chat_id: i64,
        req: &ApprovalRequestRecord,
    ) -> Result<(), TelegramError> {
        if !self.cfg.is_allowed_chat(chat_id) {
            return Err(TelegramError::UnauthorizedChat(chat_id));
        }

        let safe_summary = redact_sensitive_text(&req.summary);
        let text = format!(
            "[saif-bot Approval Required]\nID: {}\nThread: {}\nKind: {}\nSummary: {}",
            req.approval_id, req.thread_id, req.kind, safe_summary
        );
        let body = json!({
            "chat_id": chat_id,
            "text": text,
            "reply_markup": {
                "inline_keyboard": [
                    [
                        { "text": "Approve", "callback_data": format!("approve:{}", req.approval_id) },
                        { "text": "Deny", "callback_data": format!("deny:{}", req.approval_id) }
                    ],
                    [
                        { "text": "Details", "callback_data": format!("details:{}", req.approval_id) }
                    ]
                ]
            }
        });
        self.post_json("sendMessage", &body).await?;
        Ok(())
    }

    pub async fn send_text(&self, chat_id: i64, text: &str) -> Result<(), TelegramError> {
        let safe = redact_sensitive_text(text);
        self.post_json(
            "sendMessage",
            &json!({
                "chat_id": chat_id,
                "text": safe,
            }),
        )
        .await?;
        Ok(())
    }

    async fn answer_callback(&self, callback_id: &str, text: &str) -> Result<(), TelegramError> {
        self.post_json(
            "answerCallbackQuery",
            &json!({
                "callback_query_id": callback_id,
                "text": redact_sensitive_text(text),
            }),
        )
        .await?;
        Ok(())
    }

    async fn post_json(&self, method: &str, body: &Value) -> Result<Value, TelegramError> {
        let resp = self
            .http
            .post(self.endpoint(method))
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let v: Value = resp.json().await?;
        if !status.is_success() || v.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(TelegramError::Api(format!("HTTP {status}: {v}")));
        }
        Ok(v)
    }

    /// Fetch updates via `getUpdates` long-polling.
    pub async fn fetch_updates(
        &self,
        offset: Option<i64>,
        timeout_secs: u64,
    ) -> Result<Vec<Value>, TelegramError> {
        let v = self
            .post_json(
                "getUpdates",
                &json!({
                    "offset": offset,
                    "timeout": timeout_secs,
                    "allowed_updates": ["message", "callback_query"]
                }),
            )
            .await?;
        Ok(v["result"].as_array().cloned().unwrap_or_default())
    }

    /// Process a single Telegram Bot update (`/approve`, `/deny`, `/status`, `/swap`, `callback_query`).
    pub async fn handle_update(
        &self,
        update: &Value,
        broker: &ApprovalBroker,
        store: &Arc<Mutex<VaultStore>>,
    ) -> Result<String, TelegramError> {
        if let Some(cb) = update.get("callback_query") {
            let chat_id = cb["message"]["chat"]["id"].as_i64().unwrap_or(0);
            if !self.cfg.is_allowed_chat(chat_id) {
                return Err(TelegramError::UnauthorizedChat(chat_id));
            }
            let cb_id = cb["id"].as_str().unwrap_or("");
            let data = cb["data"].as_str().unwrap_or("");
            let reply = if let Some(id) = data.strip_prefix("approve:") {
                match broker.resolve_approval(id.trim(), ApprovalDecision::Approve, "telegram") {
                    Ok(rec) => format!("Approved {} ({})", rec.approval_id, rec.kind),
                    Err(e) => format!("Approval error: {e}"),
                }
            } else if let Some(id) = data.strip_prefix("deny:") {
                match broker.resolve_approval(id.trim(), ApprovalDecision::Deny, "telegram") {
                    Ok(rec) => format!("Denied {} ({})", rec.approval_id, rec.kind),
                    Err(e) => format!("Approval error: {e}"),
                }
            } else if let Some(id) = data.strip_prefix("details:") {
                let detail = {
                    let g = store.lock().expect("vault mutex");
                    match g.get_approval_request(id.trim()) {
                        Ok(Some(rec)) => format!(
                            "{} [{}] thread={}\n{}",
                            rec.approval_id, rec.status, rec.thread_id, rec.summary
                        ),
                        Ok(None) => format!("Not found: {id}"),
                        Err(e) => format!("Error: {e}"),
                    }
                };
                let _ = self.send_text(chat_id, &detail).await;
                detail
            } else {
                "Unsupported action".to_string()
            };
            if !cb_id.is_empty() {
                let _ = self.answer_callback(cb_id, &reply).await;
            }
            return Ok(reply);
        }

        let Some(msg) = update.get("message") else {
            return Ok("ignored".to_string());
        };
        let chat_id = msg["chat"]["id"].as_i64().unwrap_or(0);
        if !self.cfg.is_allowed_chat(chat_id) {
            return Err(TelegramError::UnauthorizedChat(chat_id));
        }

        let text = msg["text"].as_str().unwrap_or("").trim();
        let parts: Vec<&str> = text.split_whitespace().collect();
        let reply = match parts.first().copied() {
            Some("/approve") => match parts.get(1) {
                Some(id) => {
                    match broker.resolve_approval(id, ApprovalDecision::Approve, "telegram") {
                        Ok(rec) => format!("Approved {} ({})", rec.approval_id, rec.kind),
                        Err(e) => format!("Approve failed: {e}"),
                    }
                }
                None => "Usage: /approve <approval_id>".to_string(),
            },
            Some("/deny") => match parts.get(1) {
                Some(id) => match broker.resolve_approval(id, ApprovalDecision::Deny, "telegram") {
                    Ok(rec) => format!("Denied {} ({})", rec.approval_id, rec.kind),
                    Err(e) => format!("Deny failed: {e}"),
                },
                None => "Usage: /deny <approval_id>".to_string(),
            },
            Some("/status") => {
                let g = store.lock().expect("vault mutex");
                let threads = g.list_threads().unwrap_or_default();
                let needs_you = threads
                    .iter()
                    .filter(|t| t.inbox_state == InboxState::NeedsYou)
                    .count();
                let pending = g
                    .list_approval_requests(Some("pending"))
                    .unwrap_or_default()
                    .len();
                format!(
                    "saif-bot status: {} threads ({} NeedsYou), {} pending approvals",
                    threads.len(),
                    needs_you,
                    pending
                )
            }
            Some("/swap") => match (parts.get(1), parts.get(2)) {
                (Some(thread_id), Some(profile_id)) => {
                    let g = store.lock().expect("vault mutex");
                    match (g.get_thread(thread_id), g.get_profile(profile_id)) {
                        (Ok(Some(_)), Ok(Some(prof))) => {
                            let now = Utc::now().timestamp();
                            match g.update_thread_harness_and_profile(
                                thread_id,
                                prof.harness,
                                &prof.profile_id,
                                None,
                                now,
                            ) {
                                Ok(_) => format!(
                                    "Swapped thread '{thread_id}' to '{}' ({})",
                                    prof.profile_id, prof.harness
                                ),
                                Err(e) => format!("Swap failed: {e}"),
                            }
                        }
                        (Ok(None), _) => format!("Thread '{thread_id}' not found"),
                        (_, Ok(None)) => format!("Profile '{profile_id}' not found"),
                        (Err(e), _) | (_, Err(e)) => format!("Vault error: {e}"),
                    }
                }
                _ => "Usage: /swap <thread_id> <profile_id>".to_string(),
            },
            _ => {
                "Commands: /status, /approve <id>, /deny <id>, /swap <thread> <profile>".to_string()
            }
        };

        let _ = self.send_text(chat_id, &reply).await;
        Ok(reply)
    }
}

/// Format a secret-redacted Telegram handoff card for SAIF B2B retainer leads.
pub fn format_b2b_lead_handoff_message(
    prospect: &str,
    vertical: &str,
    tier: &str,
    roi_multiple: f64,
    approval_id: &str,
) -> String {
    let clean_field = |raw: &str| -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            "-".to_string()
        } else {
            redact_sensitive_text(trimmed)
        }
    };
    let safe_prospect = clean_field(prospect);
    let safe_vertical = clean_field(vertical);
    let safe_tier = clean_field(tier);
    let safe_approval_id = clean_field(approval_id);
    let roi_text = if roi_multiple.is_finite() && roi_multiple >= 0.0 {
        format!("{roi_multiple:.2}x")
    } else {
        "0.00x".to_string()
    };

    format!(
        "[SAIF B2B Retainer Lead]\nApproval ID: {safe_approval_id}\nProspect: {safe_prospect}\nVertical: {safe_vertical}\nRecommended Tier: {safe_tier}\nEstimated ROI: {roi_text}\nActions: /approve {safe_approval_id} | /deny {safe_approval_id}"
    )
}

/// Spawn a cancellable Telegram `getUpdates` background polling task.
pub fn spawn_long_poll_loop(
    adapter: TelegramApprovalAdapter,
    broker: Arc<ApprovalBroker>,
    store: Arc<Mutex<VaultStore>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut offset: Option<i64> = None;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = adapter.fetch_updates(offset, 20) => {
                    match res {
                        Ok(updates) => {
                            for upd in updates {
                                if let Some(uid) = upd["update_id"].as_i64() {
                                    offset = Some(uid + 1);
                                }
                                let _ = adapter.handle_update(&upd, &broker, &store).await;
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                            }
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_b2b_lead_handoff_card_and_redacts_embedded_secrets() {
        let msg = format_b2b_lead_handoff_message(
            "TB Indojaya fr_live_secretLeadToken12",
            "toko-bangunan",
            "SAIF Growth (3-Box)",
            4.75,
            "appr-b2b-01 GOCSPX-LeakTest1234",
        );
        assert!(msg.contains("[SAIF B2B Retainer Lead]"));
        assert!(msg.contains("Prospect: TB Indojaya [REDACTED_API_KEY]"));
        assert!(msg.contains("Vertical: toko-bangunan"));
        assert!(msg.contains("Recommended Tier: SAIF Growth (3-Box)"));
        assert!(msg.contains("Estimated ROI: 4.75x"));
        assert!(msg.contains("/approve appr-b2b-01 [REDACTED_API_KEY]"));
        assert!(!msg.contains("fr_live_secretLeadToken12"));
        assert!(!msg.contains("GOCSPX-LeakTest1234"));
    }
}
