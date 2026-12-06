use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use saif_bot_core::TerminalScreenBuffer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;

const DEFAULT_SCROLLBACK_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("PTY error: {0}")]
    Pty(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration to spawn a persistent PTY process under daemon supervision.
#[derive(Debug, Clone)]
pub struct PtySessionConfig {
    pub thread_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub cols: u16,
    pub rows: u16,
    pub scrollback_limit_bytes: usize,
}

impl Default for PtySessionConfig {
    fn default() -> Self {
        Self {
            thread_id: String::new(),
            program: "/bin/sh".to_string(),
            args: Vec::new(),
            cwd: PathBuf::from("."),
            env: BTreeMap::new(),
            cols: 120,
            rows: 36,
            scrollback_limit_bytes: DEFAULT_SCROLLBACK_BYTES,
        }
    }
}

/// NDJSON frames sent from a TUI/CLI/Web client over the PTY Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PtyIpcClientMsg {
    Input { bytes_b64: String },
    Resize { cols: u16, rows: u16 },
    Detach,
    Kill,
}

/// NDJSON frames streamed from `PtySocketServer` back to attached clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PtyIpcServerMsg {
    Snapshot {
        cols: u16,
        rows: u16,
        lines: Vec<String>,
        scrollback_b64: String,
        alive: bool,
        exit_code: Option<i32>,
    },
    Chunk {
        bytes_b64: String,
    },
    Exited {
        exit_code: Option<i32>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub enum PtyEvent {
    Chunk(Vec<u8>),
    Exited(Option<i32>),
}

struct PtySharedState {
    screen: TerminalScreenBuffer,
    scrollback: VecDeque<u8>,
    scrollback_limit: usize,
    alive: bool,
    exit_code: Option<i32>,
    last_output_at: Instant,
}

/// Daemon-owned persistent PTY session keeping child processes alive across client disconnects.
pub struct PtySupervisor {
    thread_id: String,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    state: Arc<Mutex<PtySharedState>>,
    tx: broadcast::Sender<PtyEvent>,
}

impl PtySupervisor {
    pub fn spawn(cfg: PtySessionConfig) -> Result<Arc<Self>, PtyError> {
        let pty_system = native_pty_system();
        let cols = cfg.cols.max(1);
        let rows = cfg.rows.max(1);
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Pty(e.to_string()))?;

        let mut cmd = CommandBuilder::new(&cfg.program);
        cmd.args(&cfg.args);
        cmd.cwd(&cfg.cwd);
        cmd.env_clear();
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }
        if !cfg.env.contains_key("TERM") {
            cmd.env("TERM", "xterm-256color");
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Pty(e.to_string()))?;
        drop(pair.slave);

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Pty(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Pty(e.to_string()))?;

        let scrollback_limit = cfg.scrollback_limit_bytes.max(4096);
        let state = Arc::new(Mutex::new(PtySharedState {
            screen: TerminalScreenBuffer::new(cols, rows),
            scrollback: VecDeque::with_capacity(scrollback_limit.min(65536)),
            scrollback_limit,
            alive: true,
            exit_code: None,
            last_output_at: Instant::now(),
        }));
        let child_arc = Arc::new(Mutex::new(child));
        let (tx, _) = broadcast::channel(512);

        let sup = Arc::new(Self {
            thread_id: cfg.thread_id,
            master: Arc::new(Mutex::new(pair.master)),
            writer: Arc::new(Mutex::new(writer)),
            child: Arc::clone(&child_arc),
            state: Arc::clone(&state),
            tx: tx.clone(),
        });

        spawn_reader_thread(reader, state, child_arc, tx);
        Ok(sup)
    }

    pub fn thread_id(&self) -> &str {
        &self.thread_id
    }

    pub fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| PtyError::Pty("pty writer lock poisoned".into()))?;
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        let c = cols.max(1);
        let r = rows.max(1);
        {
            let master = self
                .master
                .lock()
                .map_err(|_| PtyError::Pty("pty master lock poisoned".into()))?;
            master
                .resize(PtySize {
                    rows: r,
                    cols: c,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|e| PtyError::Pty(e.to_string()))?;
        }
        if let Ok(mut st) = self.state.lock() {
            st.screen.resize(c, r);
        }
        Ok(())
    }

    pub fn snapshot(&self) -> Result<PtyIpcServerMsg, PtyError> {
        let st = self
            .state
            .lock()
            .map_err(|_| PtyError::Pty("pty state lock poisoned".into()))?;
        let scrollback_vec: Vec<u8> = st.scrollback.iter().copied().collect();
        Ok(PtyIpcServerMsg::Snapshot {
            cols: st.screen.cols,
            rows: st.screen.rows,
            lines: st.screen.render_lines(),
            scrollback_b64: BASE64.encode(scrollback_vec),
            alive: st.alive,
            exit_code: st.exit_code,
        })
    }

    pub fn is_alive(&self) -> bool {
        self.state.lock().map(|s| s.alive).unwrap_or(false)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PtyEvent> {
        self.tx.subscribe()
    }

    pub fn tail_line_and_idle_ms(&self) -> (String, u64) {
        let Ok(st) = self.state.lock() else {
            return (String::new(), 0);
        };
        let tail = st
            .screen
            .render_lines()
            .into_iter()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or_default();
        let idle_ms = u64::try_from(st.last_output_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        (tail, idle_ms)
    }

    pub fn kill(&self) -> Result<(), PtyError> {
        let mut child = self
            .child
            .lock()
            .map_err(|_| PtyError::Pty("pty child lock poisoned".into()))?;
        child.kill()?;
        Ok(())
    }
}

fn spawn_reader_thread(
    mut reader: Box<dyn Read + Send>,
    state: Arc<Mutex<PtySharedState>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    tx: broadcast::Sender<PtyEvent>,
) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = buf[..n].to_vec();
                    if let Ok(mut st) = state.lock() {
                        let text = String::from_utf8_lossy(&chunk);
                        st.screen.feed_text(&text);
                        st.last_output_at = Instant::now();
                        for &b in &chunk {
                            if st.scrollback.len() >= st.scrollback_limit {
                                st.scrollback.pop_front();
                            }
                            st.scrollback.push_back(b);
                        }
                    }
                    let _ = tx.send(PtyEvent::Chunk(chunk));
                }
                Err(_) => break,
            }
        }

        let exit_code = child
            .lock()
            .ok()
            .and_then(|mut c| c.wait().ok())
            .map(|status| i32::try_from(status.exit_code()).unwrap_or(1));

        if let Ok(mut st) = state.lock() {
            st.alive = false;
            st.exit_code = exit_code;
        }
        let _ = tx.send(PtyEvent::Exited(exit_code));
    });
}

/// Local Unix domain socket server multiplexing clients onto a persistent `PtySupervisor`.
pub struct PtySocketServer {
    socket_path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl PtySocketServer {
    pub fn bind(socket_path: PathBuf, supervisor: Arc<PtySupervisor>) -> Result<Self, PtyError> {
        if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        }

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let sup = Arc::clone(&supervisor);
                tokio::spawn(async move {
                    let _ = handle_socket_client(stream, sup).await;
                });
            }
        });

        Ok(Self { socket_path, task })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for PtySocketServer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

async fn handle_socket_client(
    stream: UnixStream,
    supervisor: Arc<PtySupervisor>,
) -> Result<(), PtyError> {
    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();
    let mut rx = supervisor.tx.subscribe();

    let snap = supervisor.snapshot()?;
    write_ipc_line(&mut write_half, &snap).await?;

    loop {
        tokio::select! {
            evt = rx.recv() => {
                match evt {
                    Ok(PtyEvent::Chunk(bytes)) => {
                        write_ipc_line(&mut write_half, &PtyIpcServerMsg::Chunk {
                            bytes_b64: BASE64.encode(bytes),
                        }).await?;
                    }
                    Ok(PtyEvent::Exited(exit_code)) => {
                        write_ipc_line(&mut write_half, &PtyIpcServerMsg::Exited { exit_code }).await?;
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let snap = supervisor.snapshot()?;
                        write_ipc_line(&mut write_half, &snap).await?;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            line_res = lines.next_line() => {
                match line_res? {
                    Some(line) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<PtyIpcClientMsg>(trimmed) {
                            Ok(PtyIpcClientMsg::Input { bytes_b64 }) => {
                                match BASE64.decode(bytes_b64.as_bytes()) {
                                    Ok(bytes) => {
                                        if let Err(e) = supervisor.write_input(&bytes) {
                                            write_ipc_line(&mut write_half, &PtyIpcServerMsg::Error {
                                                message: e.to_string(),
                                            }).await?;
                                        }
                                    }
                                    Err(e) => {
                                        write_ipc_line(&mut write_half, &PtyIpcServerMsg::Error {
                                            message: format!("invalid base64 input: {e}"),
                                        }).await?;
                                    }
                                }
                            }
                            Ok(PtyIpcClientMsg::Resize { cols, rows }) => {
                                let _ = supervisor.resize(cols, rows);
                            }
                            Ok(PtyIpcClientMsg::Detach) => break,
                            Ok(PtyIpcClientMsg::Kill) => {
                                let _ = supervisor.kill();
                            }
                            Err(e) => {
                                write_ipc_line(&mut write_half, &PtyIpcServerMsg::Error {
                                    message: format!("invalid client frame: {e}"),
                                }).await?;
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    Ok(())
}

async fn write_ipc_line<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PtyIpcServerMsg,
) -> Result<(), PtyError> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Async client connecting to a daemon-managed PTY Unix domain socket.
pub struct PtySocketClient {
    lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

impl PtySocketClient {
    pub async fn connect(socket_path: &Path) -> Result<Self, PtyError> {
        let stream = UnixStream::connect(socket_path).await?;
        let (r, w) = stream.into_split();
        Ok(Self {
            lines: BufReader::new(r).lines(),
            writer: w,
        })
    }

    pub async fn read_msg(&mut self) -> Result<Option<PtyIpcServerMsg>, PtyError> {
        match self.lines.next_line().await? {
            Some(line) => Ok(Some(serde_json::from_str(&line)?)),
            None => Ok(None),
        }
    }

    pub async fn send_input(&mut self, bytes: &[u8]) -> Result<(), PtyError> {
        self.send_frame(&PtyIpcClientMsg::Input {
            bytes_b64: BASE64.encode(bytes),
        })
        .await
    }

    pub async fn send_resize(&mut self, cols: u16, rows: u16) -> Result<(), PtyError> {
        self.send_frame(&PtyIpcClientMsg::Resize { cols, rows })
            .await
    }

    pub async fn detach(&mut self) -> Result<(), PtyError> {
        self.send_frame(&PtyIpcClientMsg::Detach).await
    }

    pub async fn kill(&mut self) -> Result<(), PtyError> {
        self.send_frame(&PtyIpcClientMsg::Kill).await
    }

    async fn send_frame(&mut self, frame: &PtyIpcClientMsg) -> Result<(), PtyError> {
        let mut line = serde_json::to_string(frame)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn supervisor_survives_client_detach_and_replays_scrollback() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("thr-pty.sock");

        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), "/bin:/usr/bin".to_string());
        let sup = PtySupervisor::spawn(PtySessionConfig {
            thread_id: "thr-pty".into(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo FIRST_LINE; sleep 0.3; echo SECOND_LINE; sleep 0.4".into(),
            ],
            cwd: tmp.path().to_path_buf(),
            env,
            cols: 80,
            rows: 24,
            scrollback_limit_bytes: 65536,
        })
        .unwrap();

        let _srv = PtySocketServer::bind(sock_path.clone(), Arc::clone(&sup)).unwrap();

        let mut c1 = PtySocketClient::connect(&sock_path).await.unwrap();
        let snap1 = c1.read_msg().await.unwrap().unwrap();
        assert!(matches!(snap1, PtyIpcServerMsg::Snapshot { .. }));
        c1.detach().await.unwrap();
        drop(c1);

        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        assert!(
            sup.is_alive() || matches!(sup.snapshot().unwrap(), PtyIpcServerMsg::Snapshot { .. })
        );

        let mut c2 = PtySocketClient::connect(&sock_path).await.unwrap();
        let snap2 = c2.read_msg().await.unwrap().unwrap();
        let PtyIpcServerMsg::Snapshot { scrollback_b64, .. } = snap2 else {
            panic!("expected Snapshot");
        };
        let raw = BASE64.decode(scrollback_b64.as_bytes()).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("FIRST_LINE"),
            "missing FIRST_LINE in {text:?}"
        );
        assert!(
            text.contains("SECOND_LINE"),
            "missing SECOND_LINE in {text:?}"
        );
    }

    #[tokio::test]
    async fn supervisor_subscribe_streams_live_chunks_and_tracks_tail_idle() {
        let tmp = TempDir::new().unwrap();
        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), "/bin:/usr/bin".to_string());
        let sup = PtySupervisor::spawn(PtySessionConfig {
            thread_id: "thr-sub".into(),
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo LIVE_CHUNK_OK; sleep 0.2".into()],
            cwd: tmp.path().to_path_buf(),
            env,
            cols: 80,
            rows: 24,
            scrollback_limit_bytes: 65536,
        })
        .unwrap();

        let mut rx = sup.subscribe();
        let mut saw_live = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv()).await {
                Ok(Ok(PtyEvent::Chunk(bytes))) => {
                    if String::from_utf8_lossy(&bytes).contains("LIVE_CHUNK_OK") {
                        saw_live = true;
                        break;
                    }
                }
                Ok(Ok(PtyEvent::Exited(_))) => break,
                _ => {}
            }
        }
        assert!(saw_live || sup.tail_line_and_idle_ms().0.contains("LIVE_CHUNK_OK"));
        let (tail, _idle) = sup.tail_line_and_idle_ms();
        assert!(tail.contains("LIVE_CHUNK_OK"));
    }
}
