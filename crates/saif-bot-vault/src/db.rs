use rusqlite::{params, Connection, OptionalExtension};
use saif_bot_core::{
    redact_sensitive_text, AccountState, ApprovalKind, HarnessKind, InboxState, LoginProfileRecord,
    NodeSnapshot, NodeStatus, QuotaBucket, ThreadMode, ThreadSummary,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

const MAX_FTS_INDEX_CHARS: usize = 8192;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("SQLite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("domain validation error: {0}")]
    Domain(#[from] saif_bot_core::DomainError),
}

const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    magic_dns TEXT NOT NULL,
    tailscale_ip TEXT NOT NULL,
    os TEXT NOT NULL,
    total_ram_mb INTEGER NOT NULL,
    avail_ram_mb INTEGER NOT NULL,
    active_sessions INTEGER NOT NULL DEFAULT 0,
    max_sessions INTEGER NOT NULL DEFAULT 3,
    status TEXT NOT NULL,
    last_heartbeat_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_profiles (
    profile_id TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    label TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(node_id),
    capsule_dir TEXT NOT NULL,
    priority_rank INTEGER NOT NULL DEFAULT 100,
    max_concurrent INTEGER NOT NULL DEFAULT 1,
    active_leases INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    cooldown_until INTEGER,
    last_error TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL REFERENCES login_profiles(profile_id) ON DELETE CASCADE,
    group_name TEXT NOT NULL,
    bucket_id TEXT NOT NULL,
    bucket_name TEXT NOT NULL,
    window_label TEXT NOT NULL,
    remaining_fraction REAL NOT NULL,
    reset_time TEXT,
    captured_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    thread_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    repo_root TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    branch_name TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    allocated_port INTEGER,
    owner_node_id TEXT NOT NULL REFERENCES nodes(node_id),
    active_profile_id TEXT REFERENCES login_profiles(profile_id),
    harness TEXT NOT NULL,
    external_session_id TEXT,
    inbox_state TEXT NOT NULL,
    mode_preference TEXT NOT NULL DEFAULT 'chat',
    pty_socket_path TEXT,
    migrated_to_node TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS turns (
    turn_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    profile_id TEXT NOT NULL,
    harness TEXT NOT NULL,
    user_prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    fallback_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_summary TEXT,
    stop_reason TEXT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    UNIQUE(thread_id, seq)
);

CREATE TABLE IF NOT EXISTS turn_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    turn_id TEXT NOT NULL REFERENCES turns(turn_id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS diff_annotations (
    annotation_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    hunk_header TEXT NOT NULL,
    old_line INTEGER,
    new_line INTEGER,
    line_side TEXT NOT NULL,
    comment TEXT NOT NULL,
    dispatched_turn_id TEXT REFERENCES turns(turn_id),
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    resolved_via TEXT,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    sub_id TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth_secret TEXT NOT NULL,
    device_label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_sent_at INTEGER
);

CREATE TABLE IF NOT EXISTS thread_migrations (
    migration_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    from_node_id TEXT NOT NULL,
    to_node_id TEXT NOT NULL,
    patch_sha256 TEXT NOT NULL,
    patch_bytes INTEGER NOT NULL CHECK (patch_bytes < 52428800),
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS turns_fts USING fts5(
    thread_id UNINDEXED,
    turn_id UNINDEXED,
    searchable_text,
    tokenize = 'trigram'
);
"#;

/// SQLite WAL persistence handle for `saif-bot` (`~/.saif-bot/state.db`).
pub struct VaultStore {
    conn: Connection,
}

#[derive(Debug, Clone, Copy)]
pub struct NewTurnRecord<'a> {
    pub turn_id: &'a str,
    pub thread_id: &'a str,
    pub seq: i64,
    pub profile_id: &'a str,
    pub harness: HarnessKind,
    pub user_prompt: &'a str,
    pub started_at: i64,
}

/// Full persisted thread row stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRecord {
    pub thread_id: String,
    pub title: String,
    pub repo_root: String,
    pub worktree_path: String,
    pub branch_name: String,
    pub base_commit_sha: String,
    pub allocated_port: Option<u16>,
    pub owner_node_id: String,
    pub active_profile_id: Option<String>,
    pub harness: HarnessKind,
    pub external_session_id: Option<String>,
    pub inbox_state: InboxState,
    pub mode_preference: ThreadMode,
    pub pty_socket_path: Option<String>,
    pub migrated_to_node: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ThreadRecord {
    pub fn to_summary(&self) -> ThreadSummary {
        ThreadSummary {
            thread_id: self.thread_id.clone(),
            title: self.title.clone(),
            repo_root: self.repo_root.clone(),
            worktree_path: self.worktree_path.clone(),
            branch_name: self.branch_name.clone(),
            owner_node_id: self.owner_node_id.clone(),
            active_profile_id: self.active_profile_id.clone(),
            harness: self.harness,
            inbox_state: self.inbox_state,
            mode_preference: self.mode_preference,
            updated_at: self.updated_at,
        }
    }
}

/// Parameters for creating a new thread row in `threads`.
#[derive(Debug, Clone, Copy)]
pub struct NewThreadRecord<'a> {
    pub thread_id: &'a str,
    pub title: &'a str,
    pub repo_root: &'a str,
    pub worktree_path: &'a str,
    pub branch_name: &'a str,
    pub base_commit_sha: &'a str,
    pub allocated_port: Option<u16>,
    pub owner_node_id: &'a str,
    pub active_profile_id: Option<&'a str>,
    pub harness: HarnessKind,
    pub inbox_state: InboxState,
    pub mode_preference: ThreadMode,
    pub pty_socket_path: Option<&'a str>,
    pub created_at: i64,
}

/// Line-anchored diff annotation persisted in `diff_annotations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffAnnotationRecord {
    pub annotation_id: String,
    pub thread_id: String,
    pub file_path: String,
    pub hunk_header: String,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub line_side: String,
    pub comment: String,
    pub dispatched_turn_id: Option<String>,
    pub status: String,
    pub created_at: i64,
}

/// Interactive human-approval request persisted in `approval_requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestRecord {
    pub approval_id: String,
    pub thread_id: String,
    pub kind: ApprovalKind,
    pub summary: String,
    pub payload_json: String,
    pub status: String,
    pub resolved_via: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

/// Persisted cross-node migration ledger row (`thread_migrations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadMigrationRecord {
    pub migration_id: String,
    pub thread_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub patch_sha256: String,
    pub patch_bytes: u64,
    pub state: String,
    pub created_at: i64,
}

/// Serializable snapshot of a persisted `turns` row for cross-node hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSnapshotRecord {
    pub turn_id: String,
    pub thread_id: String,
    pub seq: i64,
    pub profile_id: String,
    pub harness: HarnessKind,
    pub user_prompt: String,
    pub status: String,
    pub fallback_count: u32,
    pub checkpoint_summary: Option<String>,
    pub stop_reason: Option<String>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

/// Serializable snapshot of a persisted `turn_events` row for cross-node hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnEventSnapshotRecord {
    pub turn_id: String,
    pub thread_id: String,
    pub event_kind: String,
    pub payload_json: String,
    pub created_at: i64,
}

/// Stored Web Push subscription (`push_subscriptions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscriptionRecord {
    pub sub_id: String,
    pub endpoint: String,
    pub p256dh: String,
    pub auth_secret: String,
    pub device_label: String,
    pub created_at: i64,
    pub last_sent_at: Option<i64>,
}

impl VaultStore {
    pub fn open(db_path: &Path) -> Result<Self, VaultError> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        Self::init_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self, VaultError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, VaultError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA_V1_DDL)?;
        Ok(Self { conn })
    }

    pub fn journal_mode(&self) -> Result<String, VaultError> {
        Ok(self
            .conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get::<_, String>(0))?)
    }

    pub fn upsert_node(&self, node: &NodeSnapshot) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO nodes (
                node_id, hostname, magic_dns, tailscale_ip, os,
                total_ram_mb, avail_ram_mb, active_sessions, max_sessions, status, last_heartbeat_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(node_id) DO UPDATE SET
                hostname = excluded.hostname,
                magic_dns = excluded.magic_dns,
                tailscale_ip = excluded.tailscale_ip,
                os = excluded.os,
                total_ram_mb = excluded.total_ram_mb,
                avail_ram_mb = excluded.avail_ram_mb,
                active_sessions = excluded.active_sessions,
                max_sessions = excluded.max_sessions,
                status = excluded.status,
                last_heartbeat_at = excluded.last_heartbeat_at",
            params![
                node.node_id,
                node.hostname,
                node.magic_dns,
                node.tailscale_ip,
                node.os,
                i64::try_from(node.total_ram_mb).unwrap_or(i64::MAX),
                i64::try_from(node.avail_ram_mb).unwrap_or(i64::MAX),
                i64::from(node.active_sessions),
                i64::from(node.max_sessions),
                node.status.as_str(),
                node.last_heartbeat_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeSnapshot>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT node_id, hostname, magic_dns, tailscale_ip, os,
                    total_ram_mb, avail_ram_mb, active_sessions, max_sessions, status, last_heartbeat_at
             FROM nodes
             ORDER BY node_id ASC",
        )?;
        let rows = stmt.query_map([], map_node_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_node_row(row?)?);
        }
        Ok(out)
    }

    pub fn get_node(&self, node_id: &str) -> Result<Option<NodeSnapshot>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT node_id, hostname, magic_dns, tailscale_ip, os,
                    total_ram_mb, avail_ram_mb, active_sessions, max_sessions, status, last_heartbeat_at
             FROM nodes
             WHERE node_id = ?1",
        )?;
        let row = stmt.query_row(params![node_id], map_node_row).optional()?;
        match row {
            Some(raw) => Ok(Some(decode_node_row(raw)?)),
            None => Ok(None),
        }
    }

    pub fn upsert_profile(&self, profile: &LoginProfileRecord) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO login_profiles (
                profile_id, harness, label, node_id, capsule_dir, priority_rank,
                max_concurrent, active_leases, state, cooldown_until, last_error, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(profile_id) DO UPDATE SET
                harness = excluded.harness,
                label = excluded.label,
                node_id = excluded.node_id,
                capsule_dir = excluded.capsule_dir,
                priority_rank = excluded.priority_rank,
                max_concurrent = excluded.max_concurrent,
                state = excluded.state,
                cooldown_until = excluded.cooldown_until,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at",
            params![
                profile.profile_id,
                profile.harness.as_str(),
                profile.label,
                profile.node_id,
                profile.capsule_dir,
                profile.priority_rank,
                i64::from(profile.max_concurrent),
                i64::from(profile.active_leases),
                profile.state.as_str(),
                profile.cooldown_until,
                profile.last_error,
                profile.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_profile(&self, profile_id: &str) -> Result<Option<LoginProfileRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, harness, label, node_id, capsule_dir, priority_rank,
                    max_concurrent, active_leases, state, cooldown_until, last_error, updated_at
             FROM login_profiles
             WHERE profile_id = ?1",
        )?;
        let row = stmt
            .query_row(params![profile_id], map_profile_row)
            .optional()?;
        match row {
            Some(raw) => Ok(Some(decode_profile_row(raw)?)),
            None => Ok(None),
        }
    }

    pub fn list_profiles(&self) -> Result<Vec<LoginProfileRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, harness, label, node_id, capsule_dir, priority_rank,
                    max_concurrent, active_leases, state, cooldown_until, last_error, updated_at
             FROM login_profiles
             ORDER BY priority_rank ASC, profile_id ASC",
        )?;
        let rows = stmt.query_map([], map_profile_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_profile_row(row?)?);
        }
        Ok(out)
    }

    pub fn update_profile_state(
        &self,
        profile_id: &str,
        state: AccountState,
        cooldown_until: Option<i64>,
        last_error: Option<&str>,
        updated_at: i64,
    ) -> Result<usize, VaultError> {
        let sanitized_err = last_error.map(redact_sensitive_text);
        let changed = self.conn.execute(
            "UPDATE login_profiles
             SET state = ?2,
                 cooldown_until = ?3,
                 last_error = ?4,
                 updated_at = ?5
             WHERE profile_id = ?1",
            params![
                profile_id,
                state.as_str(),
                cooldown_until,
                sanitized_err,
                updated_at
            ],
        )?;
        Ok(changed)
    }

    /// Atomically claim one concurrent lease slot if profile is routable and below `max_concurrent`.
    pub fn try_acquire_lease(&self, profile_id: &str, now_epoch: i64) -> Result<bool, VaultError> {
        let changed = self.conn.execute(
            "UPDATE login_profiles
             SET active_leases = active_leases + 1,
                 updated_at = ?2
             WHERE profile_id = ?1
               AND state IN ('active', 'soft_limited')
               AND active_leases < max_concurrent
               AND (cooldown_until IS NULL OR cooldown_until <= ?2)",
            params![profile_id, now_epoch],
        )?;
        Ok(changed == 1)
    }

    pub fn release_lease(&self, profile_id: &str, now_epoch: i64) -> Result<(), VaultError> {
        self.conn.execute(
            "UPDATE login_profiles
             SET active_leases = MAX(active_leases - 1, 0),
                 updated_at = ?2
             WHERE profile_id = ?1",
            params![profile_id, now_epoch],
        )?;
        Ok(())
    }

    pub fn record_quota_snapshots(
        &mut self,
        profile_id: &str,
        buckets: &[QuotaBucket],
        captured_at: i64,
    ) -> Result<(), VaultError> {
        for bucket in buckets {
            bucket.validate()?;
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO quota_snapshots (
                    profile_id, group_name, bucket_id, bucket_name, window_label,
                    remaining_fraction, reset_time, captured_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for b in buckets {
                stmt.execute(params![
                    profile_id,
                    b.group_name,
                    b.bucket_id,
                    b.bucket_name,
                    b.window_label,
                    b.remaining_fraction,
                    b.reset_time,
                    captured_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn latest_quota_for_profile(
        &self,
        profile_id: &str,
    ) -> Result<Vec<QuotaBucket>, VaultError> {
        let latest_ts: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(captured_at) FROM quota_snapshots WHERE profile_id = ?1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        let Some(ts) = latest_ts else {
            return Ok(Vec::new());
        };

        let mut stmt = self.conn.prepare(
            "SELECT group_name, bucket_id, bucket_name, window_label, remaining_fraction, reset_time
             FROM quota_snapshots
             WHERE profile_id = ?1 AND captured_at = ?2
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![profile_id, ts], |row| {
            Ok(QuotaBucket {
                group_name: row.get(0)?,
                bucket_id: row.get(1)?,
                bucket_name: row.get(2)?,
                window_label: row.get(3)?,
                remaining_fraction: row.get(4)?,
                reset_time: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Create or update minimal thread metadata (primarily used by tests and runtime hydration).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_thread_record(
        &self,
        thread_id: &str,
        title: &str,
        repo_root: &str,
        worktree_path: &str,
        branch_name: &str,
        base_commit_sha: &str,
        owner_node_id: &str,
        active_profile_id: Option<&str>,
        harness: HarnessKind,
        now_epoch: i64,
    ) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO threads (
                thread_id, title, repo_root, worktree_path, branch_name, base_commit_sha,
                owner_node_id, active_profile_id, harness, inbox_state, mode_preference,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'idle', 'chat', ?10, ?10)
             ON CONFLICT(thread_id) DO UPDATE SET
                title = excluded.title,
                active_profile_id = excluded.active_profile_id,
                harness = excluded.harness,
                updated_at = excluded.updated_at",
            params![
                thread_id,
                title,
                repo_root,
                worktree_path,
                branch_name,
                base_commit_sha,
                owner_node_id,
                active_profile_id,
                harness.as_str(),
                now_epoch,
            ],
        )?;
        Ok(())
    }

    pub fn insert_turn_record(&self, turn: NewTurnRecord<'_>) -> Result<(), VaultError> {
        let clean_prompt = redact_sensitive_text(turn.user_prompt);
        self.conn.execute(
            "INSERT INTO turns (
                turn_id, thread_id, seq, profile_id, harness, user_prompt, status, started_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'running', ?7)",
            params![
                turn.turn_id,
                turn.thread_id,
                turn.seq,
                turn.profile_id,
                turn.harness.as_str(),
                clean_prompt,
                turn.started_at,
            ],
        )?;
        Ok(())
    }

    pub fn next_turn_seq(&self, thread_id: &str) -> Result<i64, VaultError> {
        let next: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM turns WHERE thread_id = ?1",
            params![thread_id],
            |row| row.get(0),
        )?;
        Ok(next)
    }

    pub fn create_thread(&self, t: NewThreadRecord<'_>) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO threads (
                thread_id, title, repo_root, worktree_path, branch_name, base_commit_sha,
                allocated_port, owner_node_id, active_profile_id, harness, external_session_id,
                inbox_state, mode_preference, pty_socket_path, migrated_to_node,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?13, NULL, ?14, ?14)",
            params![
                t.thread_id,
                t.title,
                t.repo_root,
                t.worktree_path,
                t.branch_name,
                t.base_commit_sha,
                t.allocated_port.map(i64::from),
                t.owner_node_id,
                t.active_profile_id,
                t.harness.as_str(),
                t.inbox_state.as_str(),
                t.mode_preference.as_str(),
                t.pty_socket_path,
                t.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_thread(&self, thread_id: &str) -> Result<Option<ThreadRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT thread_id, title, repo_root, worktree_path, branch_name, base_commit_sha,
                    allocated_port, owner_node_id, active_profile_id, harness, external_session_id,
                    inbox_state, mode_preference, pty_socket_path, migrated_to_node,
                    created_at, updated_at
             FROM threads
             WHERE thread_id = ?1",
        )?;
        let row = stmt
            .query_row(params![thread_id], map_thread_row)
            .optional()?;
        match row {
            Some(raw) => Ok(Some(decode_thread_row(raw)?)),
            None => Ok(None),
        }
    }

    pub fn list_threads(&self) -> Result<Vec<ThreadRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT thread_id, title, repo_root, worktree_path, branch_name, base_commit_sha,
                    allocated_port, owner_node_id, active_profile_id, harness, external_session_id,
                    inbox_state, mode_preference, pty_socket_path, migrated_to_node,
                    created_at, updated_at
             FROM threads
             ORDER BY updated_at DESC, thread_id ASC",
        )?;
        let rows = stmt.query_map([], map_thread_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(decode_thread_row(r?)?);
        }
        Ok(out)
    }

    pub fn update_thread_state(
        &self,
        thread_id: &str,
        inbox_state: InboxState,
        active_profile_id: Option<&str>,
        external_session_id: Option<&str>,
        pty_socket_path: Option<&str>,
        updated_at: i64,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE threads
             SET inbox_state = ?2,
                 active_profile_id = COALESCE(?3, active_profile_id),
                 external_session_id = COALESCE(?4, external_session_id),
                 pty_socket_path = COALESCE(?5, pty_socket_path),
                 updated_at = ?6
             WHERE thread_id = ?1",
            params![
                thread_id,
                inbox_state.as_str(),
                active_profile_id,
                external_session_id,
                pty_socket_path,
                updated_at,
            ],
        )?;
        Ok(changed)
    }

    pub fn update_thread_harness_and_profile(
        &self,
        thread_id: &str,
        harness: HarnessKind,
        active_profile_id: &str,
        external_session_id: Option<&str>,
        updated_at: i64,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE threads
             SET harness = ?2,
                 active_profile_id = ?3,
                 external_session_id = ?4,
                 updated_at = ?5
             WHERE thread_id = ?1",
            params![
                thread_id,
                harness.as_str(),
                active_profile_id,
                external_session_id,
                updated_at,
            ],
        )?;
        Ok(changed)
    }

    pub fn finish_turn(
        &self,
        turn_id: &str,
        status: &str,
        stop_reason: Option<&str>,
        fallback_count: u32,
        checkpoint_summary: Option<&str>,
        finished_at: i64,
    ) -> Result<usize, VaultError> {
        let clean_summary = checkpoint_summary.map(redact_sensitive_text);
        let changed = self.conn.execute(
            "UPDATE turns
             SET status = ?2,
                 stop_reason = ?3,
                 fallback_count = ?4,
                 checkpoint_summary = ?5,
                 finished_at = ?6
             WHERE turn_id = ?1",
            params![
                turn_id,
                status,
                stop_reason,
                i64::from(fallback_count),
                clean_summary,
                finished_at,
            ],
        )?;
        Ok(changed)
    }

    pub fn add_diff_annotation(&self, ann: &DiffAnnotationRecord) -> Result<(), VaultError> {
        let clean_comment = redact_sensitive_text(&ann.comment);
        self.conn.execute(
            "INSERT INTO diff_annotations (
                annotation_id, thread_id, file_path, hunk_header, old_line, new_line,
                line_side, comment, dispatched_turn_id, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                ann.annotation_id,
                ann.thread_id,
                ann.file_path,
                ann.hunk_header,
                ann.old_line.map(i64::from),
                ann.new_line.map(i64::from),
                ann.line_side,
                clean_comment,
                ann.dispatched_turn_id,
                ann.status,
                ann.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_diff_annotations(
        &self,
        thread_id: &str,
        status_filter: Option<&str>,
    ) -> Result<Vec<DiffAnnotationRecord>, VaultError> {
        let mut stmt = match status_filter {
            Some(_) => self.conn.prepare(
                "SELECT annotation_id, thread_id, file_path, hunk_header, old_line, new_line,
                        line_side, comment, dispatched_turn_id, status, created_at
                 FROM diff_annotations
                 WHERE thread_id = ?1 AND status = ?2
                 ORDER BY created_at ASC, annotation_id ASC",
            )?,
            None => self.conn.prepare(
                "SELECT annotation_id, thread_id, file_path, hunk_header, old_line, new_line,
                        line_side, comment, dispatched_turn_id, status, created_at
                 FROM diff_annotations
                 WHERE thread_id = ?1
                 ORDER BY created_at ASC, annotation_id ASC",
            )?,
        };

        let mapper = |row: &rusqlite::Row<'_>| {
            let old_line: Option<i64> = row.get(4)?;
            let new_line: Option<i64> = row.get(5)?;
            Ok(DiffAnnotationRecord {
                annotation_id: row.get(0)?,
                thread_id: row.get(1)?,
                file_path: row.get(2)?,
                hunk_header: row.get(3)?,
                old_line: old_line.and_then(|v| u32::try_from(v).ok()),
                new_line: new_line.and_then(|v| u32::try_from(v).ok()),
                line_side: row.get(6)?,
                comment: row.get(7)?,
                dispatched_turn_id: row.get(8)?,
                status: row.get(9)?,
                created_at: row.get(10)?,
            })
        };

        let mut out = Vec::new();
        if let Some(status) = status_filter {
            let rows = stmt.query_map(params![thread_id, status], mapper)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let rows = stmt.query_map(params![thread_id], mapper)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn mark_annotations_sent(
        &self,
        thread_id: &str,
        turn_id: &str,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE diff_annotations
             SET status = 'sent',
                 dispatched_turn_id = ?2
             WHERE thread_id = ?1 AND status = 'draft'",
            params![thread_id, turn_id],
        )?;
        Ok(changed)
    }

    pub fn allocated_ports(&self) -> Result<Vec<u16>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT allocated_port
             FROM threads
             WHERE allocated_port IS NOT NULL
               AND migrated_to_node IS NULL
             ORDER BY allocated_port ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(port) = u16::try_from(r?) {
                out.push(port);
            }
        }
        Ok(out)
    }

    /// Persist a turn event after applying `redact_sensitive_text` to prevent secret leakage.
    pub fn append_turn_event(
        &self,
        turn_id: &str,
        thread_id: &str,
        event_kind: &str,
        payload_json: &str,
        created_at: i64,
    ) -> Result<(), VaultError> {
        let sanitized = redact_sensitive_text(payload_json);
        self.conn.execute(
            "INSERT INTO turn_events (turn_id, thread_id, event_kind, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![turn_id, thread_id, event_kind, sanitized, created_at],
        )?;
        Ok(())
    }

    /// Index sanitized turn text into FTS5 trigram storage, capped at `8,192` chars.
    pub fn index_turn_fts(
        &self,
        thread_id: &str,
        turn_id: &str,
        text: &str,
    ) -> Result<(), VaultError> {
        let sanitized = redact_sensitive_text(text);
        let clipped = truncate_chars(&sanitized, MAX_FTS_INDEX_CHARS);
        self.conn.execute(
            "INSERT INTO turns_fts (thread_id, turn_id, searchable_text) VALUES (?1, ?2, ?3)",
            params![thread_id, turn_id, clipped],
        )?;
        Ok(())
    }

    /// Search `turns_fts` safely using quoted trigram `MATCH` (or `LIKE` for 1–2 char queries).
    pub fn search_turns_fts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(String, String, String)>, VaultError> {
        let sanitized: String = query
            .chars()
            .filter(|c| !c.is_control() && *c != '"')
            .collect();
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let max_rows = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);

        if trimmed.chars().count() < 3 {
            let pattern = format!("%{}%", escape_like(trimmed));
            let mut stmt = self.conn.prepare(
                "SELECT thread_id, turn_id, searchable_text
                 FROM turns_fts
                 WHERE searchable_text LIKE ?1 ESCAPE '\\'
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pattern, max_rows], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            return Ok(out);
        }

        let match_expr = format!("\"{trimmed}\"");
        let mut stmt = self.conn.prepare(
            "SELECT thread_id, turn_id, searchable_text
             FROM turns_fts
             WHERE turns_fts MATCH ?1
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![match_expr, max_rows], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn update_thread_mode(
        &self,
        thread_id: &str,
        mode: ThreadMode,
        updated_at: i64,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE threads SET mode_preference = ?2, updated_at = ?3 WHERE thread_id = ?1",
            params![thread_id, mode.as_str(), updated_at],
        )?;
        Ok(changed)
    }

    /// Persist an interactive approval request after redacting and clipping summary to 512 chars.
    pub fn insert_approval_request(&self, req: &ApprovalRequestRecord) -> Result<(), VaultError> {
        let clean_summary = redact_sensitive_text(&req.summary);
        let clipped_summary = truncate_chars(&clean_summary, 512);
        let clean_payload = redact_sensitive_text(&req.payload_json);
        self.conn.execute(
            "INSERT INTO approval_requests (
                approval_id, thread_id, kind, summary, payload_json, status,
                resolved_via, expires_at, created_at, resolved_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                req.approval_id,
                req.thread_id,
                req.kind.as_str(),
                clipped_summary,
                clean_payload,
                req.status,
                req.resolved_via,
                req.expires_at,
                req.created_at,
                req.resolved_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_approval_request(
        &self,
        approval_id: &str,
    ) -> Result<Option<ApprovalRequestRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT approval_id, thread_id, kind, summary, payload_json, status,
                    resolved_via, expires_at, created_at, resolved_at
             FROM approval_requests
             WHERE approval_id = ?1",
        )?;
        let row = stmt
            .query_row(params![approval_id], map_approval_row)
            .optional()?;
        match row {
            Some(raw) => Ok(Some(decode_approval_row(raw)?)),
            None => Ok(None),
        }
    }

    pub fn list_approval_requests(
        &self,
        status_filter: Option<&str>,
    ) -> Result<Vec<ApprovalRequestRecord>, VaultError> {
        let mut stmt = match status_filter {
            Some(_) => self.conn.prepare(
                "SELECT approval_id, thread_id, kind, summary, payload_json, status,
                        resolved_via, expires_at, created_at, resolved_at
                 FROM approval_requests
                 WHERE status = ?1
                 ORDER BY created_at DESC, approval_id ASC",
            )?,
            None => self.conn.prepare(
                "SELECT approval_id, thread_id, kind, summary, payload_json, status,
                        resolved_via, expires_at, created_at, resolved_at
                 FROM approval_requests
                 ORDER BY created_at DESC, approval_id ASC",
            )?,
        };
        let mut out = Vec::new();
        if let Some(status) = status_filter {
            let rows = stmt.query_map(params![status], map_approval_row)?;
            for r in rows {
                out.push(decode_approval_row(r?)?);
            }
        } else {
            let rows = stmt.query_map([], map_approval_row)?;
            for r in rows {
                out.push(decode_approval_row(r?)?);
            }
        }
        Ok(out)
    }

    /// Atomically resolve a pending approval request (`WHERE status = 'pending'`).
    pub fn resolve_approval_request(
        &self,
        approval_id: &str,
        status: &str,
        resolved_via: &str,
        resolved_at: i64,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE approval_requests
             SET status = ?2,
                 resolved_via = ?3,
                 resolved_at = ?4
             WHERE approval_id = ?1 AND status = 'pending'",
            params![approval_id, status, resolved_via, resolved_at],
        )?;
        Ok(changed)
    }

    pub fn expire_pending_approvals(&self, now_epoch: i64) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE approval_requests
             SET status = 'expired',
                 resolved_at = ?1
             WHERE status = 'pending' AND expires_at <= ?1",
            params![now_epoch],
        )?;
        Ok(changed)
    }

    pub fn upsert_push_subscription(&self, sub: &PushSubscriptionRecord) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO push_subscriptions (
                sub_id, endpoint, p256dh, auth_secret, device_label, created_at, last_sent_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(endpoint) DO UPDATE SET
                p256dh = excluded.p256dh,
                auth_secret = excluded.auth_secret,
                device_label = excluded.device_label",
            params![
                sub.sub_id,
                sub.endpoint,
                sub.p256dh,
                sub.auth_secret,
                sub.device_label,
                sub.created_at,
                sub.last_sent_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_push_subscriptions(&self) -> Result<Vec<PushSubscriptionRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT sub_id, endpoint, p256dh, auth_secret, device_label, created_at, last_sent_at
             FROM push_subscriptions
             ORDER BY created_at DESC, sub_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PushSubscriptionRecord {
                sub_id: row.get(0)?,
                endpoint: row.get(1)?,
                p256dh: row.get(2)?,
                auth_secret: row.get(3)?,
                device_label: row.get(4)?,
                created_at: row.get(5)?,
                last_sent_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_push_subscription(&self, endpoint: &str) -> Result<usize, VaultError> {
        let deleted = self.conn.execute(
            "DELETE FROM push_subscriptions WHERE endpoint = ?1",
            params![endpoint],
        )?;
        Ok(deleted)
    }

    pub fn touch_push_subscription(&self, sub_id: &str, sent_at: i64) -> Result<(), VaultError> {
        self.conn.execute(
            "UPDATE push_subscriptions SET last_sent_at = ?2 WHERE sub_id = ?1",
            params![sub_id, sent_at],
        )?;
        Ok(())
    }

    pub fn insert_thread_migration(&self, rec: &ThreadMigrationRecord) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO thread_migrations (
                migration_id, thread_id, from_node_id, to_node_id,
                patch_sha256, patch_bytes, state, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.migration_id,
                rec.thread_id,
                rec.from_node_id,
                rec.to_node_id,
                rec.patch_sha256,
                i64::try_from(rec.patch_bytes).unwrap_or(i64::MAX),
                rec.state,
                rec.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_thread_migration_state(
        &self,
        migration_id: &str,
        state: &str,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE thread_migrations SET state = ?2 WHERE migration_id = ?1",
            params![migration_id, state],
        )?;
        Ok(changed)
    }

    pub fn list_thread_migrations(
        &self,
        thread_id: Option<&str>,
    ) -> Result<Vec<ThreadMigrationRecord>, VaultError> {
        let mut stmt = match thread_id {
            Some(_) => self.conn.prepare(
                "SELECT migration_id, thread_id, from_node_id, to_node_id,
                        patch_sha256, patch_bytes, state, created_at
                 FROM thread_migrations
                 WHERE thread_id = ?1
                 ORDER BY created_at DESC, migration_id ASC",
            )?,
            None => self.conn.prepare(
                "SELECT migration_id, thread_id, from_node_id, to_node_id,
                        patch_sha256, patch_bytes, state, created_at
                 FROM thread_migrations
                 ORDER BY created_at DESC, migration_id ASC",
            )?,
        };

        let mapper = |row: &rusqlite::Row<'_>| {
            let bytes_raw: i64 = row.get(5)?;
            Ok(ThreadMigrationRecord {
                migration_id: row.get(0)?,
                thread_id: row.get(1)?,
                from_node_id: row.get(2)?,
                to_node_id: row.get(3)?,
                patch_sha256: row.get(4)?,
                patch_bytes: u64::try_from(bytes_raw.max(0)).unwrap_or(0),
                state: row.get(6)?,
                created_at: row.get(7)?,
            })
        };

        let mut out = Vec::new();
        if let Some(tid) = thread_id {
            let rows = stmt.query_map(params![tid], mapper)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let rows = stmt.query_map([], mapper)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Atomically park a migrated source thread (`WHERE migrated_to_node IS NULL`) to prevent split-brain.
    pub fn mark_thread_migrated(
        &self,
        thread_id: &str,
        to_node_id: &str,
        updated_at: i64,
    ) -> Result<usize, VaultError> {
        let changed = self.conn.execute(
            "UPDATE threads
             SET migrated_to_node = ?2,
                 inbox_state = 'idle',
                 updated_at = ?3
             WHERE thread_id = ?1 AND migrated_to_node IS NULL",
            params![thread_id, to_node_id, updated_at],
        )?;
        Ok(changed)
    }

    pub fn list_turns_for_thread(
        &self,
        thread_id: &str,
    ) -> Result<Vec<TurnSnapshotRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT turn_id, thread_id, seq, profile_id, harness, user_prompt, status,
                    fallback_count, checkpoint_summary, stop_reason, started_at, finished_at
             FROM turns
             WHERE thread_id = ?1
             ORDER BY seq ASC, started_at ASC",
        )?;
        let rows = stmt.query_map(params![thread_id], map_turn_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(decode_turn_row(r?)?);
        }
        Ok(out)
    }

    pub fn list_turn_events_for_thread(
        &self,
        thread_id: &str,
    ) -> Result<Vec<TurnEventSnapshotRecord>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT turn_id, thread_id, event_kind, payload_json, created_at
             FROM turn_events
             WHERE thread_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![thread_id], |row| {
            Ok(TurnEventSnapshotRecord {
                turn_id: row.get(0)?,
                thread_id: row.get(1)?,
                event_kind: row.get(2)?,
                payload_json: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Hydrate a migrated turn row onto `target_thread_id`, redacting prompt and summary fields.
    pub fn hydrate_migrated_turn(
        &self,
        turn: &TurnSnapshotRecord,
        target_thread_id: &str,
    ) -> Result<(), VaultError> {
        let clean_prompt = redact_sensitive_text(&turn.user_prompt);
        let clean_summary = turn
            .checkpoint_summary
            .as_deref()
            .map(redact_sensitive_text);
        self.conn.execute(
            "INSERT OR IGNORE INTO turns (
                turn_id, thread_id, seq, profile_id, harness, user_prompt, status,
                fallback_count, checkpoint_summary, stop_reason, started_at, finished_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                turn.turn_id,
                target_thread_id,
                turn.seq,
                turn.profile_id,
                turn.harness.as_str(),
                clean_prompt,
                turn.status,
                i64::from(turn.fallback_count),
                clean_summary,
                turn.stop_reason,
                turn.started_at,
                turn.finished_at,
            ],
        )?;
        Ok(())
    }
}

type RawNodeRow = (
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    String,
    i64,
);

fn map_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawNodeRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn decode_node_row(raw: RawNodeRow) -> Result<NodeSnapshot, VaultError> {
    let (
        node_id,
        hostname,
        magic_dns,
        tailscale_ip,
        os,
        total_ram_mb,
        avail_ram_mb,
        active_sessions,
        max_sessions,
        status_raw,
        last_heartbeat_at,
    ) = raw;
    Ok(NodeSnapshot {
        node_id,
        hostname,
        magic_dns,
        tailscale_ip,
        os,
        total_ram_mb: u64::try_from(total_ram_mb.max(0)).unwrap_or(0),
        avail_ram_mb: u64::try_from(avail_ram_mb.max(0)).unwrap_or(0),
        active_sessions: u32::try_from(active_sessions.max(0)).unwrap_or(0),
        max_sessions: u32::try_from(max_sessions.max(0)).unwrap_or(0),
        status: status_raw.parse::<NodeStatus>()?,
        last_heartbeat_at,
    })
}

type RawTurnRow = (
    String,
    String,
    i64,
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
    Option<String>,
    i64,
    Option<i64>,
);

fn map_turn_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawTurnRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn decode_turn_row(raw: RawTurnRow) -> Result<TurnSnapshotRecord, VaultError> {
    let (
        turn_id,
        thread_id,
        seq,
        profile_id,
        harness_raw,
        user_prompt,
        status,
        fallback_count,
        checkpoint_summary,
        stop_reason,
        started_at,
        finished_at,
    ) = raw;
    Ok(TurnSnapshotRecord {
        turn_id,
        thread_id,
        seq,
        profile_id,
        harness: harness_raw.parse::<HarnessKind>()?,
        user_prompt,
        status,
        fallback_count: u32::try_from(fallback_count.max(0)).unwrap_or(0),
        checkpoint_summary,
        stop_reason,
        started_at,
        finished_at,
    })
}

type RawApprovalRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
    Option<i64>,
);

fn map_approval_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawApprovalRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

fn decode_approval_row(raw: RawApprovalRow) -> Result<ApprovalRequestRecord, VaultError> {
    let (
        approval_id,
        thread_id,
        kind_raw,
        summary,
        payload_json,
        status,
        resolved_via,
        expires_at,
        created_at,
        resolved_at,
    ) = raw;
    Ok(ApprovalRequestRecord {
        approval_id,
        thread_id,
        kind: kind_raw.parse::<ApprovalKind>()?,
        summary,
        payload_json,
        status,
        resolved_via,
        expires_at,
        created_at,
        resolved_at,
    })
}

type RawProfileRow = (
    String,
    String,
    String,
    String,
    String,
    i32,
    i64,
    i64,
    String,
    Option<i64>,
    Option<String>,
    i64,
);

fn map_profile_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawProfileRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn decode_profile_row(raw: RawProfileRow) -> Result<LoginProfileRecord, VaultError> {
    let (
        profile_id,
        harness_raw,
        label,
        node_id,
        capsule_dir,
        priority_rank,
        max_concurrent,
        active_leases,
        state_raw,
        cooldown_until,
        last_error,
        updated_at,
    ) = raw;
    Ok(LoginProfileRecord {
        profile_id,
        harness: harness_raw.parse::<HarnessKind>()?,
        label,
        node_id,
        capsule_dir,
        priority_rank,
        max_concurrent: u32::try_from(max_concurrent.max(0)).unwrap_or(0),
        active_leases: u32::try_from(active_leases.max(0)).unwrap_or(0),
        state: state_raw.parse::<AccountState>()?,
        cooldown_until,
        last_error,
        updated_at,
    })
}

fn truncate_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}

type RawThreadRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<i64>,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    i64,
);

fn map_thread_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawThreadRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
    ))
}

fn decode_thread_row(raw: RawThreadRow) -> Result<ThreadRecord, VaultError> {
    let (
        thread_id,
        title,
        repo_root,
        worktree_path,
        branch_name,
        base_commit_sha,
        allocated_port,
        owner_node_id,
        active_profile_id,
        harness_raw,
        external_session_id,
        inbox_state_raw,
        mode_raw,
        pty_socket_path,
        migrated_to_node,
        created_at,
        updated_at,
    ) = raw;
    Ok(ThreadRecord {
        thread_id,
        title,
        repo_root,
        worktree_path,
        branch_name,
        base_commit_sha,
        allocated_port: allocated_port.and_then(|p| u16::try_from(p).ok()),
        owner_node_id,
        active_profile_id,
        harness: harness_raw.parse::<HarnessKind>()?,
        external_session_id,
        inbox_state: inbox_state_raw.parse::<InboxState>()?,
        mode_preference: mode_raw.parse::<ThreadMode>()?,
        pty_socket_path,
        migrated_to_node,
        created_at,
        updated_at,
    })
}

fn escape_like(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn seed_node_and_profile(store: &VaultStore, profile_id: &str) {
        store
            .upsert_node(&NodeSnapshot {
                node_id: "local".into(),
                hostname: "saif-group".into(),
                magic_dns: "saif-group.tail55b8e3.ts.net".into(),
                tailscale_ip: "100.85.55.67".into(),
                os: "linux".into(),
                total_ram_mb: 7623,
                avail_ram_mb: 5889,
                active_sessions: 0,
                max_sessions: 4,
                status: NodeStatus::Online,
                last_heartbeat_at: 1_700_000_000,
            })
            .unwrap();
        store
            .upsert_profile(&LoginProfileRecord {
                profile_id: profile_id.into(),
                harness: HarnessKind::Agy,
                label: "Primary".into(),
                node_id: "local".into(),
                capsule_dir: "/tmp/capsules/agy-01".into(),
                priority_rank: 10,
                max_concurrent: 1,
                active_leases: 0,
                state: AccountState::Active,
                cooldown_until: None,
                last_error: None,
                updated_at: 1_700_000_000,
            })
            .unwrap();
    }

    #[test]
    fn wal_mode_atomic_leases_and_redacted_turn_events() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        let mut store = VaultStore::open(&db_path).unwrap();
        assert_eq!(store.journal_mode().unwrap().to_lowercase(), "wal");

        seed_node_and_profile(&store, "agy-01");
        assert!(store.try_acquire_lease("agy-01", 1_700_000_010).unwrap());
        assert!(!store.try_acquire_lease("agy-01", 1_700_000_011).unwrap());
        store.release_lease("agy-01", 1_700_000_012).unwrap();
        assert!(store.try_acquire_lease("agy-01", 1_700_000_013).unwrap());

        store
            .record_quota_snapshots(
                "agy-01",
                &[QuotaBucket {
                    group_name: "Gemini Models".into(),
                    bucket_id: "gemini-5h".into(),
                    bucket_name: "Five Hour Limit Remaining".into(),
                    window_label: "5h".into(),
                    remaining_fraction: 0.517,
                    reset_time: Some("2026-12-03T08:00:00Z".into()),
                }],
                1_700_000_020,
            )
            .unwrap();
        let latest = store.latest_quota_for_profile("agy-01").unwrap();
        assert_eq!(latest.len(), 1);
        assert!((latest[0].remaining_fraction - 0.517).abs() < 1e-6);

        store
            .upsert_thread_record(
                "thr-1",
                "Test thread",
                "/repo",
                "/wt",
                "saif/test",
                "deadbeef",
                "local",
                Some("agy-01"),
                HarnessKind::Agy,
                1_700_000_030,
            )
            .unwrap();
        store
            .insert_turn_record(NewTurnRecord {
                turn_id: "turn-1",
                thread_id: "thr-1",
                seq: 1,
                profile_id: "agy-01",
                harness: HarnessKind::Agy,
                user_prompt: "Run with --token supersecret",
                started_at: 1_700_000_031,
            })
            .unwrap();
        store
            .append_turn_event(
                "turn-1",
                "thr-1",
                "tool_result",
                "{\"out\":\"Authorization: Bearer my-super-secret-jwt-1234\"}",
                1_700_000_032,
            )
            .unwrap();
        store
            .index_turn_fts(
                "thr-1",
                "turn-1",
                "migrated auth handler with Bearer secret1234567890",
            )
            .unwrap();

        let hits = store.search_turns_fts("migrated auth", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].2.contains("secret1234567890"));
    }

    #[test]
    fn thread_crud_finish_turn_diff_annotations_and_ports() {
        let store = VaultStore::open_in_memory().unwrap();
        seed_node_and_profile(&store, "agy-01");

        store
            .create_thread(NewThreadRecord {
                thread_id: "thr-w2",
                title: "Wave 2 thread",
                repo_root: "/repo",
                worktree_path: "/tmp/wt/thr-w2",
                branch_name: "saif/wave2",
                base_commit_sha: "abc123",
                allocated_port: Some(41000),
                owner_node_id: "local",
                active_profile_id: Some("agy-01"),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Idle,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: Some("/tmp/thr-w2.sock"),
                created_at: 100,
            })
            .unwrap();

        let got = store.get_thread("thr-w2").unwrap().unwrap();
        assert_eq!(got.allocated_port, Some(41000));
        assert_eq!(store.allocated_ports().unwrap(), vec![41000]);

        store
            .update_thread_state(
                "thr-w2",
                InboxState::Working,
                None,
                Some("acp-99"),
                None,
                110,
            )
            .unwrap();
        let got2 = store.get_thread("thr-w2").unwrap().unwrap();
        assert_eq!(got2.inbox_state, InboxState::Working);
        assert_eq!(got2.external_session_id.as_deref(), Some("acp-99"));

        store
            .insert_turn_record(NewTurnRecord {
                turn_id: "t-1",
                thread_id: "thr-w2",
                seq: 1,
                profile_id: "agy-01",
                harness: HarnessKind::Agy,
                user_prompt: "fix auth",
                started_at: 111,
            })
            .unwrap();
        store
            .finish_turn(
                "t-1",
                "completed",
                Some("end_turn"),
                1,
                Some("done with --token secret123"),
                120,
            )
            .unwrap();

        store
            .add_diff_annotation(&DiffAnnotationRecord {
                annotation_id: "ann-1".into(),
                thread_id: "thr-w2".into(),
                file_path: "src/lib.rs".into(),
                hunk_header: "@@ -1,3 +1,4 @@".into(),
                old_line: None,
                new_line: Some(3),
                line_side: "add".into(),
                comment: "avoid --api-key sk-ant-secret1234567890 here".into(),
                dispatched_turn_id: None,
                status: "draft".into(),
                created_at: 121,
            })
            .unwrap();

        let drafts = store
            .list_diff_annotations("thr-w2", Some("draft"))
            .unwrap();
        assert_eq!(drafts.len(), 1);
        assert!(!drafts[0].comment.contains("sk-ant-secret1234567890"));
        assert_eq!(store.mark_annotations_sent("thr-w2", "t-1").unwrap(), 1);
        assert!(store
            .list_diff_annotations("thr-w2", Some("draft"))
            .unwrap()
            .is_empty());
        assert_eq!(store.list_threads().unwrap().len(), 1);
    }

    #[test]
    fn approvals_atomic_resolve_expiry_and_push_subscriptions_crud() {
        let store = VaultStore::open_in_memory().unwrap();
        seed_node_and_profile(&store, "agy-01");
        store
            .create_thread(NewThreadRecord {
                thread_id: "thr-w3",
                title: "Wave 3 thread",
                repo_root: "/repo",
                worktree_path: "/tmp/wt/thr-w3",
                branch_name: "saif/wave3",
                base_commit_sha: "abc123",
                allocated_port: Some(41000),
                owner_node_id: "local",
                active_profile_id: Some("agy-01"),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Idle,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: None,
                created_at: 100,
            })
            .unwrap();

        store
            .update_thread_mode("thr-w3", ThreadMode::Terminal, 101)
            .unwrap();
        assert_eq!(
            store.get_thread("thr-w3").unwrap().unwrap().mode_preference,
            ThreadMode::Terminal
        );

        let req = ApprovalRequestRecord {
            approval_id: "apr-1".into(),
            thread_id: "thr-w3".into(),
            kind: ApprovalKind::GitPush,
            summary: "Push branch with Bearer top-secret-token-123456".into(),
            payload_json: "{\"token\":\"sk-ant-secret1234567890\"}".into(),
            status: "pending".into(),
            resolved_via: None,
            expires_at: 500,
            created_at: 100,
            resolved_at: None,
        };
        store.insert_approval_request(&req).unwrap();
        let loaded = store.get_approval_request("apr-1").unwrap().unwrap();
        assert!(!loaded.summary.contains("top-secret-token-123456"));
        assert!(!loaded.payload_json.contains("sk-ant-secret1234567890"));

        assert_eq!(
            store
                .resolve_approval_request("apr-1", "approved", "telegram", 200)
                .unwrap(),
            1
        );
        // Double resolve must be a no-op (atomic pending guard).
        assert_eq!(
            store
                .resolve_approval_request("apr-1", "denied", "cli", 201)
                .unwrap(),
            0
        );

        let req_exp = ApprovalRequestRecord {
            approval_id: "apr-exp".into(),
            thread_id: "thr-w3".into(),
            kind: ApprovalKind::ToolExec,
            summary: "Run cargo test".into(),
            payload_json: "{}".into(),
            status: "pending".into(),
            resolved_via: None,
            expires_at: 250,
            created_at: 100,
            resolved_at: None,
        };
        store.insert_approval_request(&req_exp).unwrap();
        assert_eq!(store.expire_pending_approvals(300).unwrap(), 1);
        assert_eq!(
            store
                .get_approval_request("apr-exp")
                .unwrap()
                .unwrap()
                .status,
            "expired"
        );

        let sub = PushSubscriptionRecord {
            sub_id: "sub-1".into(),
            endpoint: "https://web.push.apple.com/Q123".into(),
            p256dh: "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM".into(),
            auth_secret: "tBHItJI5svbpez7KI4CCXg".into(),
            device_label: "iPhone Safari".into(),
            created_at: 100,
            last_sent_at: None,
        };
        store.upsert_push_subscription(&sub).unwrap();
        store.touch_push_subscription("sub-1", 210).unwrap();
        let subs = store.list_push_subscriptions().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].last_sent_at, Some(210));
        assert_eq!(
            store
                .delete_push_subscription("https://web.push.apple.com/Q123")
                .unwrap(),
            1
        );
        assert!(store.list_push_subscriptions().unwrap().is_empty());
    }

    #[test]
    fn thread_migration_ledger_check_constraint_mark_migrated_and_turn_snapshots() {
        let store = VaultStore::open_in_memory().unwrap();
        seed_node_and_profile(&store, "agy-01");
        let got_node = store.get_node("local").unwrap().unwrap();
        assert_eq!(got_node.tailscale_ip, "100.85.55.67");

        store
            .create_thread(NewThreadRecord {
                thread_id: "thr-mig-src",
                title: "Move me",
                repo_root: "/repo",
                worktree_path: "/tmp/wt/thr-mig-src",
                branch_name: "saif/move-me",
                base_commit_sha: "abc123",
                allocated_port: Some(41010),
                owner_node_id: "local",
                active_profile_id: Some("agy-01"),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Working,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: None,
                created_at: 200,
            })
            .unwrap();

        store
            .insert_turn_record(NewTurnRecord {
                turn_id: "turn-m1",
                thread_id: "thr-mig-src",
                seq: 1,
                profile_id: "agy-01",
                harness: HarnessKind::Agy,
                user_prompt: "inspect --token secret123",
                started_at: 201,
            })
            .unwrap();
        store
            .finish_turn("turn-m1", "completed", Some("end_turn"), 0, Some("ok"), 205)
            .unwrap();
        store
            .append_turn_event(
                "turn-m1",
                "thr-mig-src",
                "text_delta",
                "{\"d\":\"hi\"}",
                202,
            )
            .unwrap();

        let turns = store.list_turns_for_thread("thr-mig-src").unwrap();
        assert_eq!(turns.len(), 1);
        assert!(!turns[0].user_prompt.contains("secret123"));
        let events = store.list_turn_events_for_thread("thr-mig-src").unwrap();
        assert_eq!(events.len(), 1);

        // Hydrate turn onto another thread
        store
            .create_thread(NewThreadRecord {
                thread_id: "thr-mig-dst",
                title: "Move dst",
                repo_root: "/repo",
                worktree_path: "/tmp/wt/thr-mig-dst",
                branch_name: "saif/move-dst",
                base_commit_sha: "abc123",
                allocated_port: Some(41020),
                owner_node_id: "local",
                active_profile_id: None,
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Done,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: None,
                created_at: 210,
            })
            .unwrap();
        let mut turn_clone = turns[0].clone();
        turn_clone.turn_id = "turn-m1-hydrated".into();
        store
            .hydrate_migrated_turn(&turn_clone, "thr-mig-dst")
            .unwrap();
        assert_eq!(store.list_turns_for_thread("thr-mig-dst").unwrap().len(), 1);

        // SQLite CHECK (patch_bytes < 52428800) rejects >= 50 MiB
        let oversize = ThreadMigrationRecord {
            migration_id: "mig-too-big".into(),
            thread_id: "thr-mig-src".into(),
            from_node_id: "local".into(),
            to_node_id: "gmktec".into(),
            patch_sha256: "00".repeat(32),
            patch_bytes: 52_428_800,
            state: "prepared".into(),
            created_at: 220,
        };
        assert!(store.insert_thread_migration(&oversize).is_err());

        let valid = ThreadMigrationRecord {
            migration_id: "mig-ok".into(),
            thread_id: "thr-mig-src".into(),
            from_node_id: "local".into(),
            to_node_id: "gmktec".into(),
            patch_sha256: "aa".repeat(32),
            patch_bytes: 2048,
            state: "prepared".into(),
            created_at: 221,
        };
        store.insert_thread_migration(&valid).unwrap();
        assert_eq!(
            store
                .update_thread_migration_state("mig-ok", "committed")
                .unwrap(),
            1
        );
        let migrations = store.list_thread_migrations(Some("thr-mig-src")).unwrap();
        assert_eq!(migrations.len(), 1);
        assert_eq!(migrations[0].state, "committed");

        // mark_thread_migrated succeeds once, then prevents split-brain double migration
        assert_eq!(
            store
                .mark_thread_migrated("thr-mig-src", "gmktec", 222)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .mark_thread_migrated("thr-mig-src", "macmini", 223)
                .unwrap(),
            0
        );
        let parked = store.get_thread("thr-mig-src").unwrap().unwrap();
        assert_eq!(parked.migrated_to_node.as_deref(), Some("gmktec"));
        assert_eq!(parked.inbox_state, InboxState::Idle);
    }

    #[test]
    fn next_turn_seq_starts_at_one_and_increments() {
        let store = VaultStore::open_in_memory().unwrap();
        seed_node_and_profile(&store, "agy-01");
        store
            .create_thread(NewThreadRecord {
                thread_id: "thr-seq",
                title: "Seq test",
                repo_root: "/repo",
                worktree_path: "/tmp/wt/thr-seq",
                branch_name: "saif/seq",
                base_commit_sha: "abc123",
                allocated_port: Some(41000),
                owner_node_id: "local",
                active_profile_id: Some("agy-01"),
                harness: HarnessKind::Agy,
                inbox_state: InboxState::Idle,
                mode_preference: ThreadMode::Chat,
                pty_socket_path: None,
                created_at: 100,
            })
            .unwrap();
        assert_eq!(store.next_turn_seq("thr-seq").unwrap(), 1);
        store
            .insert_turn_record(NewTurnRecord {
                turn_id: "turn-s1",
                thread_id: "thr-seq",
                seq: 1,
                profile_id: "agy-01",
                harness: HarnessKind::Agy,
                user_prompt: "first",
                started_at: 101,
            })
            .unwrap();
        assert_eq!(store.next_turn_seq("thr-seq").unwrap(), 2);
    }
}
