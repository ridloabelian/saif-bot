use async_trait::async_trait;
use regex::Regex;
use saif_bot_core::{redact_sensitive_text, HarnessKind};
use saif_bot_vault::{CapsuleLayout, FailureSignal, SecretScope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("rate limited (HTTP 429): {detail}")]
    RateLimited {
        retry_after_secs: Option<u64>,
        detail: String,
    },
    #[error("model capacity exhausted: {0}")]
    CapacityExhausted(String),
    #[error("quota exhausted: {detail}")]
    QuotaExhausted {
        reset_time: Option<String>,
        detail: String,
    },
    #[error("authentication expired: {0}")]
    AuthExpired(String),
    #[error("turn cancelled")]
    Cancelled,
    #[error("harness process failed: {0}")]
    ProcessFailed(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl AdapterError {
    pub fn to_failure_signal(&self) -> Option<FailureSignal> {
        match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => Some(FailureSignal::RateLimit429 {
                retry_after_secs: *retry_after_secs,
            }),
            Self::CapacityExhausted(_) => Some(FailureSignal::CapacityExhausted),
            Self::QuotaExhausted { reset_time, .. } => Some(FailureSignal::QuotaZero {
                reset_time: reset_time.clone(),
            }),
            Self::AuthExpired(_) => Some(FailureSignal::AuthExpired401),
            Self::Cancelled | Self::ProcessFailed(_) | Self::Protocol(_) | Self::Io(_) => None,
        }
    }
}

/// Streaming events emitted during a harness turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdapterEvent {
    SessionReady {
        external_session_id: String,
    },
    TextDelta(String),
    ThinkingDelta(String),
    ToolStart {
        name: String,
        raw_input: String,
    },
    ToolComplete {
        name: String,
        output_preview: String,
        ok: bool,
    },
    Completed {
        stop_reason: String,
        final_text: String,
    },
}

/// Input parameters for executing a single turn on a harness adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRequest {
    pub thread_id: String,
    pub external_session_id: Option<String>,
    pub prompt: String,
    pub cwd: PathBuf,
    pub extra_env: BTreeMap<String, String>,
}

/// Final structured output produced by a completed harness turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOutput {
    pub external_session_id: String,
    pub stop_reason: String,
    pub final_text: String,
    pub tool_summaries: Vec<String>,
}

#[async_trait]
pub trait HarnessAdapter: Send + Sync {
    fn harness_kind(&self) -> HarnessKind;

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError>;
}

fn retry_after_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)retry[_ -]?after[^0-9]{0,8}(\d+)").unwrap_or_else(|_| unreachable!())
    })
}

fn oauth_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https://[^\s"'<>]+"#).unwrap_or_else(|_| unreachable!()))
}

/// Classify raw stderr/JSON error messages into a deterministic `FailureSignal`.
pub fn classify_error_text(raw: &str) -> Option<FailureSignal> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("401")
        || lower.contains("unauthorized")
        || lower.contains("invalid_api_key")
        || lower.contains("token expired")
        || lower.contains("oauth") && (lower.contains("revoked") || lower.contains("expired"))
    {
        return Some(FailureSignal::AuthExpired401);
    }
    if lower.contains("model_capacity_exhausted")
        || lower.contains("prefill_queue_overloaded")
        || lower.contains("capacity exhausted")
        || lower.contains("overloaded")
    {
        return Some(FailureSignal::CapacityExhausted);
    }
    if lower.contains("resource_exhausted")
        || lower.contains("quota exhausted")
        || lower.contains("quota exceeded")
        || lower.contains("insufficient_quota")
    {
        return Some(FailureSignal::QuotaZero { reset_time: None });
    }
    if lower.contains("429") || lower.contains("rate limit") || lower.contains("too many requests")
    {
        let retry_after_secs = retry_after_re()
            .captures(raw)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<u64>().ok());
        return Some(FailureSignal::RateLimit429 { retry_after_secs });
    }
    None
}

fn map_error_detail(detail: &str) -> AdapterError {
    let clean = redact_sensitive_text(detail);
    match classify_error_text(&clean) {
        Some(FailureSignal::RateLimit429 { retry_after_secs }) => AdapterError::RateLimited {
            retry_after_secs,
            detail: clean,
        },
        Some(FailureSignal::CapacityExhausted) => AdapterError::CapacityExhausted(clean),
        Some(FailureSignal::QuotaZero { reset_time }) => AdapterError::QuotaExhausted {
            reset_time,
            detail: clean,
        },
        Some(FailureSignal::AuthExpired401) => AdapterError::AuthExpired(clean),
        _ => AdapterError::Protocol(clean),
    }
}

/// Stdio ACP client adapter driving `agy acp` and `saif-acp` (plus custom binaries in tests).
#[derive(Debug, Clone)]
pub struct AcpStdioAdapter {
    harness: HarnessKind,
    binary: PathBuf,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl AcpStdioAdapter {
    pub fn from_capsule(
        binary: PathBuf,
        layout: &CapsuleLayout,
        scope: &SecretScope,
        saif_bot_home: &Path,
    ) -> Self {
        let args = layout.acp_args();
        let env = layout.harness_env(scope, saif_bot_home);
        Self {
            harness: layout.harness,
            binary,
            args,
            env,
        }
    }

    pub fn custom(
        harness: HarnessKind,
        binary: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    ) -> Self {
        Self {
            harness,
            binary,
            args,
            env,
        }
    }
}

#[async_trait]
impl HarnessAdapter for AcpStdioAdapter {
    fn harness_kind(&self) -> HarnessKind {
        self.harness
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        let mut child_env = self.env.clone();
        for (k, v) in &req.extra_env {
            child_env.insert(k.clone(), v.clone());
        }
        child_env.insert("BROWSER".to_string(), "true".to_string());

        let mut child = Command::new(&self.binary)
            .args(&self.args)
            .current_dir(&req.cwd)
            .env_clear()
            .envs(&child_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AdapterError::Protocol("missing ACP child stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AdapterError::Protocol("missing ACP child stdout".into()))?;
        let stderr = child.stderr.take();

        let err_buf = std::sync::Arc::new(tokio::sync::Mutex::new(String::new()));
        let err_clone = std::sync::Arc::clone(&err_buf);
        let stderr_task = tokio::spawn(async move {
            if let Some(err_stream) = stderr {
                let mut lines = BufReader::new(err_stream).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut guard = err_clone.lock().await;
                    if guard.len() < 8192 {
                        guard.push_str(&redact_sensitive_text(&line));
                        guard.push('\n');
                    }
                }
            }
        });

        let io_res = run_acp_client_io(BufReader::new(stdout), stdin, req, events, cancel).await;
        let _ = tokio::time::timeout(Duration::from_millis(500), stderr_task).await;

        match io_res {
            Ok(out) => {
                let _ = child.kill().await;
                Ok(out)
            }
            Err(err) => {
                let stderr_text = err_buf.lock().await.clone();
                let _ = child.kill().await;
                if matches!(err, AdapterError::Protocol(_)) && !stderr_text.trim().is_empty() {
                    if let Some(sig) = classify_error_text(&stderr_text) {
                        return Err(match sig {
                            FailureSignal::RateLimit429 { retry_after_secs } => {
                                AdapterError::RateLimited {
                                    retry_after_secs,
                                    detail: stderr_text,
                                }
                            }
                            FailureSignal::CapacityExhausted => {
                                AdapterError::CapacityExhausted(stderr_text)
                            }
                            FailureSignal::QuotaZero { reset_time } => {
                                AdapterError::QuotaExhausted {
                                    reset_time,
                                    detail: stderr_text,
                                }
                            }
                            FailureSignal::AuthExpired401 => AdapterError::AuthExpired(stderr_text),
                            FailureSignal::TransientError => {
                                AdapterError::ProcessFailed(stderr_text)
                            }
                        });
                    }
                }
                Err(err)
            }
        }
    }
}

/// Transport-agnostic JSON-RPC 2.0 ACP client loop matching `saif-acp` & `agy acp`.
pub async fn run_acp_client_io<R, W>(
    reader: R,
    mut writer: W,
    req: &TurnRequest,
    events: mpsc::UnboundedSender<AdapterEvent>,
    cancel: CancellationToken,
) -> Result<TurnOutput, AdapterError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();

    // 1. initialize
    send_rpc(
        &mut writer,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientInfo": { "name": "saif-bot", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
    )
    .await?;
    let init_resp = read_until_id(&mut lines, 1, None, None).await?;
    if let Some(err) = init_resp.get("error") {
        return Err(map_error_detail(&err.to_string()));
    }

    // 2. session/load or session/new
    let cwd_str = req.cwd.to_string_lossy().into_owned();
    let sess_resp = match &req.external_session_id {
        Some(sid) => {
            send_rpc(
                &mut writer,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/load",
                    "params": { "sessionId": sid, "cwd": cwd_str }
                }),
            )
            .await?;
            read_until_id(&mut lines, 2, None, None).await?
        }
        None => {
            send_rpc(
                &mut writer,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": { "cwd": cwd_str }
                }),
            )
            .await?;
            read_until_id(&mut lines, 2, None, None).await?
        }
    };
    if let Some(err) = sess_resp.get("error") {
        return Err(map_error_detail(&err.to_string()));
    }
    let session_id = sess_resp["result"]["sessionId"]
        .as_str()
        .map(ToString::to_string)
        .or_else(|| req.external_session_id.clone())
        .ok_or_else(|| AdapterError::Protocol("missing sessionId from ACP server".into()))?;
    let _ = events.send(AdapterEvent::SessionReady {
        external_session_id: session_id.clone(),
    });

    // 3. session/prompt with mid-turn cancellation
    send_rpc(
        &mut writer,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": req.prompt }]
            }
        }),
    )
    .await?;

    let mut accumulated_text = String::new();
    let mut tool_summaries = Vec::new();
    let prompt_resp = tokio::select! {
        res = read_until_id(&mut lines, 3, Some(&events), Some((&mut accumulated_text, &mut tool_summaries))) => res?,
        _ = cancel.cancelled() => {
            let _ = send_rpc(&mut writer, json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            })).await;
            return Err(AdapterError::Cancelled);
        }
    };

    if let Some(err) = prompt_resp.get("error") {
        return Err(map_error_detail(&err.to_string()));
    }
    let stop_reason = prompt_resp["result"]["stopReason"]
        .as_str()
        .unwrap_or("end_turn")
        .to_string();
    if stop_reason == "cancelled" {
        return Err(AdapterError::Cancelled);
    }

    let final_text = prompt_resp["result"]["text"]
        .as_str()
        .map(ToString::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or(accumulated_text);

    let _ = events.send(AdapterEvent::Completed {
        stop_reason: stop_reason.clone(),
        final_text: final_text.clone(),
    });

    Ok(TurnOutput {
        external_session_id: session_id,
        stop_reason,
        final_text,
        tool_summaries,
    })
}

async fn send_rpc<W: AsyncWrite + Unpin>(writer: &mut W, val: Value) -> Result<(), AdapterError> {
    let mut line = val.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_until_id<R: AsyncBufRead + Unpin>(
    lines: &mut tokio::io::Lines<R>,
    target_id: u64,
    events: Option<&mpsc::UnboundedSender<AdapterEvent>>,
    mut acc: Option<(&mut String, &mut Vec<String>)>,
) -> Result<Value, AdapterError> {
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        if val.get("method").and_then(Value::as_str) == Some("session/update") {
            let update = &val["params"]["update"];
            let kind = update["sessionUpdate"].as_str().unwrap_or("");
            match kind {
                "agent_message_chunk" => {
                    if let Some(text) = update["content"]["text"].as_str() {
                        if let Some((buf, _)) = acc.as_mut() {
                            buf.push_str(text);
                        }
                        if let Some(tx) = events {
                            let _ = tx.send(AdapterEvent::TextDelta(text.to_string()));
                        }
                    }
                }
                "agent_thought_chunk" => {
                    if let Some(text) = update["content"]["text"].as_str() {
                        if let Some(tx) = events {
                            let _ = tx.send(AdapterEvent::ThinkingDelta(text.to_string()));
                        }
                    }
                }
                "tool_call" => {
                    let name = update["title"].as_str().unwrap_or("tool").to_string();
                    let raw_input = redact_sensitive_text(&update["rawInput"].to_string());
                    if let Some(tx) = events {
                        let _ = tx.send(AdapterEvent::ToolStart { name, raw_input });
                    }
                }
                "tool_call_update" => {
                    let name = update["title"].as_str().unwrap_or("tool").to_string();
                    let ok = update["status"].as_str() == Some("completed");
                    let preview_raw = update["content"]
                        .as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|c| c["content"]["text"].as_str())
                        .unwrap_or("");
                    let preview = redact_sensitive_text(preview_raw);
                    if let Some((_, tools)) = acc.as_mut() {
                        tools.push(format!("{name}: {}", if ok { "ok" } else { "failed" }));
                    }
                    if let Some(tx) = events {
                        let _ = tx.send(AdapterEvent::ToolComplete {
                            name,
                            output_preview: preview,
                            ok,
                        });
                    }
                }
                _ => {}
            }
            continue;
        }

        if val.get("id").and_then(Value::as_u64) == Some(target_id) {
            return Ok(val);
        }
    }
    Err(AdapterError::Protocol(format!(
        "ACP stream closed before response id={target_id}"
    )))
}

/// Claude Code CLI `--print --output-format stream-json` adapter using `CLAUDE_CONFIG_DIR`.
#[derive(Debug, Clone)]
pub struct ClaudeStreamAdapter {
    binary: PathBuf,
    env: BTreeMap<String, String>,
}

impl ClaudeStreamAdapter {
    pub fn from_capsule(
        binary: PathBuf,
        layout: &CapsuleLayout,
        scope: &SecretScope,
        saif_bot_home: &Path,
    ) -> Self {
        Self {
            binary,
            env: layout.harness_env(scope, saif_bot_home),
        }
    }
}

/// Parse a single NDJSON line emitted by `claude --print --output-format stream-json --verbose`.
pub fn parse_claude_stream_line(line: &str) -> Result<Option<AdapterEvent>, AdapterError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| AdapterError::Protocol(format!("invalid claude stream JSON: {e}")))?;

    if val["is_error"].as_bool() == Some(true) || val["type"].as_str() == Some("error") {
        let msg = val["result"]
            .as_str()
            .or_else(|| val["error"]["message"].as_str())
            .unwrap_or(trimmed);
        return Err(map_error_detail(msg));
    }

    match val["type"].as_str() {
        Some("system") if val["subtype"].as_str() == Some("init") => {
            if let Some(sid) = val["session_id"].as_str() {
                return Ok(Some(AdapterEvent::SessionReady {
                    external_session_id: sid.to_string(),
                }));
            }
        }
        Some("assistant") => {
            if let Some(blocks) = val["message"]["content"].as_array() {
                for b in blocks {
                    if b["type"].as_str() == Some("text") {
                        if let Some(t) = b["text"].as_str() {
                            return Ok(Some(AdapterEvent::TextDelta(t.to_string())));
                        }
                    }
                    if b["type"].as_str() == Some("tool_use") {
                        let name = b["name"].as_str().unwrap_or("tool").to_string();
                        let raw_input = redact_sensitive_text(&b["input"].to_string());
                        return Ok(Some(AdapterEvent::ToolStart { name, raw_input }));
                    }
                }
            }
        }
        Some("result") => {
            let final_text = val["result"].as_str().unwrap_or("").to_string();
            return Ok(Some(AdapterEvent::Completed {
                stop_reason: "end_turn".to_string(),
                final_text,
            }));
        }
        _ => {}
    }
    Ok(None)
}

#[async_trait]
impl HarnessAdapter for ClaudeStreamAdapter {
    fn harness_kind(&self) -> HarnessKind {
        HarnessKind::Claude
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        let mut child_env = self.env.clone();
        for (k, v) in &req.extra_env {
            child_env.insert(k.clone(), v.clone());
        }
        child_env.insert("BROWSER".to_string(), "true".to_string());

        let mut args = vec![
            "--print".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
        ];
        if let Some(sid) = &req.external_session_id {
            args.push("--resume".to_string());
            args.push(sid.clone());
        }
        args.push(req.prompt.clone());

        let mut child = Command::new(&self.binary)
            .args(&args)
            .current_dir(&req.cwd)
            .env_clear()
            .envs(&child_env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AdapterError::Protocol("missing claude stdout".into()))?;
        let stderr = child.stderr.take();
        let mut lines = BufReader::new(stdout).lines();

        let mut session_id = req.external_session_id.clone().unwrap_or_default();
        let mut text_buf = String::new();
        let mut final_text = None;
        let mut tool_summaries = Vec::new();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    return Err(AdapterError::Cancelled);
                }
                line_res = lines.next_line() => {
                    match line_res? {
                        Some(line) => {
                            if let Some(ev) = parse_claude_stream_line(&line)? {
                                match &ev {
                                    AdapterEvent::SessionReady { external_session_id } => {
                                        session_id = external_session_id.clone();
                                    }
                                    AdapterEvent::TextDelta(t) => text_buf.push_str(t),
                                    AdapterEvent::ToolStart { name, .. } => {
                                        tool_summaries.push(format!("{name}: started"));
                                    }
                                    AdapterEvent::Completed { final_text: ft, .. } => {
                                        final_text = Some(ft.clone());
                                    }
                                    _ => {}
                                }
                                let _ = events.send(ev);
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        let status = child.wait().await?;
        if !status.success() {
            let mut err_text = String::new();
            if let Some(mut es) = stderr {
                let _ = tokio::io::AsyncReadExt::read_to_string(&mut es, &mut err_text).await;
            }
            if !err_text.trim().is_empty() {
                return Err(map_error_detail(&err_text));
            }
            return Err(AdapterError::ProcessFailed(format!(
                "claude exited with {status}"
            )));
        }

        let resolved_text = final_text.filter(|s| !s.is_empty()).unwrap_or(text_buf);
        Ok(TurnOutput {
            external_session_id: if session_id.is_empty() {
                req.thread_id.clone()
            } else {
                session_id
            },
            stop_reason: "end_turn".to_string(),
            final_text: resolved_text,
            tool_summaries,
        })
    }
}

/// Codex CLI `codex exec --json` adapter using `CODEX_HOME`.
#[derive(Debug, Clone)]
pub struct CodexExecAdapter {
    binary: PathBuf,
    env: BTreeMap<String, String>,
}

impl CodexExecAdapter {
    pub fn from_capsule(
        binary: PathBuf,
        layout: &CapsuleLayout,
        scope: &SecretScope,
        saif_bot_home: &Path,
    ) -> Self {
        Self {
            binary,
            env: layout.harness_env(scope, saif_bot_home),
        }
    }
}

/// Parse a single JSONL line emitted by `codex exec --json`.
pub fn parse_codex_jsonl_line(line: &str) -> Result<Option<AdapterEvent>, AdapterError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| AdapterError::Protocol(format!("invalid codex JSONL: {e}")))?;

    match val["type"].as_str() {
        Some("error") | Some("turn.failed") => {
            let msg = val["error"]["message"]
                .as_str()
                .or_else(|| val["message"].as_str())
                .unwrap_or(trimmed);
            return Err(map_error_detail(msg));
        }
        Some("thread.started") => {
            if let Some(tid) = val["thread_id"].as_str() {
                return Ok(Some(AdapterEvent::SessionReady {
                    external_session_id: tid.to_string(),
                }));
            }
        }
        Some("item.completed") => {
            let item = &val["item"];
            match item["type"].as_str() {
                Some("agent_message") | Some("message") => {
                    if let Some(t) = item["text"].as_str() {
                        return Ok(Some(AdapterEvent::TextDelta(t.to_string())));
                    }
                }
                Some("command_execution") => {
                    let cmd = redact_sensitive_text(item["command"].as_str().unwrap_or("shell"));
                    let ok = item["exit_code"].as_i64() == Some(0);
                    return Ok(Some(AdapterEvent::ToolComplete {
                        name: "command_execution".to_string(),
                        output_preview: cmd,
                        ok,
                    }));
                }
                _ => {}
            }
        }
        Some("turn.completed") => {
            return Ok(Some(AdapterEvent::Completed {
                stop_reason: "end_turn".to_string(),
                final_text: String::new(),
            }));
        }
        _ => {}
    }
    Ok(None)
}

#[async_trait]
impl HarnessAdapter for CodexExecAdapter {
    fn harness_kind(&self) -> HarnessKind {
        HarnessKind::Codex
    }

    async fn run_turn(
        &self,
        req: &TurnRequest,
        events: mpsc::UnboundedSender<AdapterEvent>,
        cancel: CancellationToken,
    ) -> Result<TurnOutput, AdapterError> {
        let mut child_env = self.env.clone();
        for (k, v) in &req.extra_env {
            child_env.insert(k.clone(), v.clone());
        }
        child_env.insert("BROWSER".to_string(), "true".to_string());

        let cwd_str = req.cwd.to_string_lossy().into_owned();
        let mut args = vec![
            "exec".to_string(),
            "--json".to_string(),
            "-C".to_string(),
            cwd_str,
        ];
        if let Some(sid) = &req.external_session_id {
            args.push("resume".to_string());
            args.push(sid.clone());
        }
        args.push(req.prompt.clone());

        let mut child = Command::new(&self.binary)
            .args(&args)
            .current_dir(&req.cwd)
            .env_clear()
            .envs(&child_env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AdapterError::Protocol("missing codex stdout".into()))?;
        let stderr = child.stderr.take();
        let mut lines = BufReader::new(stdout).lines();

        let mut session_id = req.external_session_id.clone().unwrap_or_default();
        let mut text_buf = String::new();
        let mut tool_summaries = Vec::new();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    return Err(AdapterError::Cancelled);
                }
                line_res = lines.next_line() => {
                    match line_res? {
                        Some(line) => {
                            if let Some(ev) = parse_codex_jsonl_line(&line)? {
                                match &ev {
                                    AdapterEvent::SessionReady { external_session_id } => {
                                        session_id = external_session_id.clone();
                                    }
                                    AdapterEvent::TextDelta(t) => text_buf.push_str(t),
                                    AdapterEvent::ToolComplete { name, ok, .. } => {
                                        tool_summaries.push(format!("{name}: {}", if *ok { "ok" } else { "failed" }));
                                    }
                                    _ => {}
                                }
                                let _ = events.send(ev);
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        let status = child.wait().await?;
        if !status.success() {
            let mut err_text = String::new();
            if let Some(mut es) = stderr {
                let _ = tokio::io::AsyncReadExt::read_to_string(&mut es, &mut err_text).await;
            }
            if !err_text.trim().is_empty() {
                return Err(map_error_detail(&err_text));
            }
            return Err(AdapterError::ProcessFailed(format!(
                "codex exited with {status}"
            )));
        }

        Ok(TurnOutput {
            external_session_id: if session_id.is_empty() {
                req.thread_id.clone()
            } else {
                session_id
            },
            stop_reason: "end_turn".to_string(),
            final_text: text_buf,
            tool_summaries,
        })
    }
}

/// Output captured while running headless `agy acp --login` with `BROWSER=true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessLoginResult {
    pub profile_id: String,
    pub auth_url: Option<String>,
    pub completed: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub output_excerpt: String,
}

/// Run `agy acp --login` with isolated `--gemini-dir` & `--app-data-dir` plus `BROWSER=true`,
/// capturing OAuth URLs without blocking on a desktop browser launcher.
pub async fn run_headless_agy_login(
    agy_bin: &Path,
    layout: &CapsuleLayout,
    scope: &SecretScope,
    saif_bot_home: &Path,
    timeout: Duration,
    url_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<HeadlessLoginResult, AdapterError> {
    if layout.harness != HarnessKind::Agy {
        return Err(AdapterError::Protocol(format!(
            "headless agy login only applies to agy harness (got {})",
            layout.harness
        )));
    }
    let mut args = vec!["acp".to_string(), "--login".to_string()];
    if let Some(gdir) = &layout.gemini_dir {
        args.push("--gemini-dir".to_string());
        args.push(gdir.to_string_lossy().into_owned());
    }
    if let Some(adir) = &layout.app_data_dir {
        args.push("--app-data-dir".to_string());
        args.push(adir.to_string_lossy().into_owned());
    }

    let child_env = layout.harness_env(scope, saif_bot_home);
    let mut child = Command::new(agy_bin)
        .args(&args)
        .env_clear()
        .envs(&child_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();

    if let Some(out) = stdout {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(out).lines();
            while let Ok(Some(l)) = r.next_line().await {
                let _ = tx.send(l);
            }
        });
    }
    if let Some(err) = stderr {
        let tx = line_tx.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(err).lines();
            while let Ok(Some(l)) = r.next_line().await {
                let _ = tx.send(l);
            }
        });
    }
    drop(line_tx);

    let mut auth_url: Option<String> = None;
    let mut excerpt = String::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut timed_out = false;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                timed_out = true;
                let _ = child.kill().await;
                break;
            }
            maybe_line = line_rx.recv() => {
                match maybe_line {
                    Some(line) => {
                        let clean = redact_sensitive_text(&line);
                        if excerpt.len() < 4096 {
                            excerpt.push_str(&clean);
                            excerpt.push('\n');
                        }
                        if auth_url.is_none() {
                            if let Some(m) = oauth_url_re().find(&line) {
                                let url = m.as_str().to_string();
                                auth_url = Some(url.clone());
                                if let Some(tx) = &url_tx {
                                    let _ = tx.send(url);
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    let status = if timed_out {
        None
    } else {
        child.wait().await.ok()
    };

    Ok(HeadlessLoginResult {
        profile_id: layout.profile_id.clone(),
        auth_url,
        completed: status.map(|s| s.success()).unwrap_or(false),
        timed_out,
        exit_code: status.and_then(|s| s.code()),
        output_excerpt: excerpt.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[test]
    fn classifies_429_capacity_quota_and_401_errors() {
        assert_eq!(
            classify_error_text("HTTP 429 Too Many Requests retry-after: 180"),
            Some(FailureSignal::RateLimit429 {
                retry_after_secs: Some(180)
            })
        );
        assert_eq!(
            classify_error_text("MODEL_CAPACITY_EXHAUSTED on backend"),
            Some(FailureSignal::CapacityExhausted)
        );
        assert_eq!(
            classify_error_text("RESOURCE_EXHAUSTED: quota exceeded"),
            Some(FailureSignal::QuotaZero { reset_time: None })
        );
        assert_eq!(
            classify_error_text("401 Unauthorized: token expired"),
            Some(FailureSignal::AuthExpired401)
        );
    }

    #[test]
    fn parses_claude_and_codex_stream_events() {
        let c1 =
            parse_claude_stream_line(r#"{"type":"system","subtype":"init","session_id":"c-1"}"#)
                .unwrap();
        assert_eq!(
            c1,
            Some(AdapterEvent::SessionReady {
                external_session_id: "c-1".into()
            })
        );
        let c2 = parse_claude_stream_line(
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"hi"}]}}"#,
        )
        .unwrap();
        assert_eq!(c2, Some(AdapterEvent::TextDelta("hi".into())));

        let k1 = parse_codex_jsonl_line(r#"{"type":"thread.started","thread_id":"cx-9"}"#).unwrap();
        assert_eq!(
            k1,
            Some(AdapterEvent::SessionReady {
                external_session_id: "cx-9".into()
            })
        );
        let k2 = parse_codex_jsonl_line(
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"done"}}"#,
        )
        .unwrap();
        assert_eq!(k2, Some(AdapterEvent::TextDelta("done".into())));
    }

    #[tokio::test]
    async fn acp_client_streams_updates_and_sends_cancel() {
        let (client_w, mut srv_r) = duplex(16384);
        let (mut srv_w, client_r) = duplex(16384);

        tokio::spawn(async move {
            let mut lines = BufReader::new(&mut srv_r).lines();
            let _init = lines.next_line().await.unwrap().unwrap();
            srv_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":1}}\n")
                .await
                .unwrap();

            let _new = lines.next_line().await.unwrap().unwrap();
            srv_w
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"sessionId\":\"acp-12\"}}\n",
                )
                .await
                .unwrap();

            let _prompt = lines.next_line().await.unwrap().unwrap();
            srv_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"sessionId\":\"acp-12\",\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"part1 \"}}}}\n")
                .await
                .unwrap();
            srv_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"sessionId\":\"acp-12\",\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"part2\"}}}}\n")
                .await
                .unwrap();
            srv_w
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"sessionId\":\"acp-12\",\"stopReason\":\"end_turn\",\"text\":\"part1 part2\"}}\n")
                .await
                .unwrap();
        });

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let req = TurnRequest {
            thread_id: "thr-1".into(),
            external_session_id: None,
            prompt: "hello".into(),
            cwd: PathBuf::from("/tmp"),
            extra_env: BTreeMap::new(),
        };
        let out = run_acp_client_io(
            BufReader::new(client_r),
            client_w,
            &req,
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(out.external_session_id, "acp-12");
        assert_eq!(out.final_text, "part1 part2");
        let mut seen = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            seen.push(ev);
        }
        assert!(seen.contains(&AdapterEvent::TextDelta("part1 ".into())));
        assert!(seen.contains(&AdapterEvent::TextDelta("part2".into())));
    }
}
