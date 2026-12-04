use crate::error::GitError;
use saif_bot_core::atomic_write_bytes;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Deterministic port-block allocator assigning non-overlapping `10`-port ranges per thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortAllocator {
    pub base_start: u16,
    pub stride: u16,
    pub max_port: u16,
}

impl Default for PortAllocator {
    fn default() -> Self {
        Self {
            base_start: 41000,
            stride: 10,
            max_port: 59990,
        }
    }
}

impl PortAllocator {
    pub fn allocate(&self, used_ports: &[u16]) -> Result<u16, GitError> {
        let mut candidate = self.base_start;
        while candidate <= self.max_port {
            let candidate_end = candidate.saturating_add(self.stride);
            let overlaps = used_ports.iter().any(|&used| {
                let used_end = used.saturating_add(self.stride);
                candidate < used_end && used < candidate_end
            });
            if !overlaps && TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
                return Ok(candidate);
            }
            match candidate.checked_add(self.stride) {
                Some(next) => candidate = next,
                None => break,
            }
        }
        Err(GitError::NoAvailablePort)
    }
}

/// Active worktree lease + isolated port/env metadata for a single managed thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeLease {
    pub thread_id: String,
    pub repo_root: PathBuf,
    pub worktree_path: PathBuf,
    pub branch_name: String,
    pub base_commit_sha: String,
    pub port_base: u16,
    pub port_span: u16,
    pub env_file_path: PathBuf,
}

impl WorktreeLease {
    pub fn env_vars(&self) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        vars.insert("SAIF_PORT_BASE".to_string(), self.port_base.to_string());
        vars.insert("PORT".to_string(), self.port_base.to_string());
        vars.insert(
            "SAIF_WORKTREE_ID".to_string(),
            self.worktree_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| self.thread_id.clone()),
        );
        vars.insert("SAIF_THREAD_ID".to_string(), self.thread_id.clone());
        vars
    }
}

/// Manages isolated `git worktree` checkouts and sidecar `.env` overlays outside the working tree.
pub struct WorktreeManager;

impl WorktreeManager {
    pub fn create_worktree(
        saif_bot_home: &Path,
        repo_root: &Path,
        thread_id: &str,
        slug: &str,
        used_ports: &[u16],
    ) -> Result<WorktreeLease, GitError> {
        Self::create_worktree_at_ref(
            saif_bot_home,
            repo_root,
            thread_id,
            slug,
            "HEAD",
            used_ports,
        )
    }

    pub fn create_worktree_at_ref(
        saif_bot_home: &Path,
        repo_root: &Path,
        thread_id: &str,
        slug: &str,
        git_ref: &str,
        used_ports: &[u16],
    ) -> Result<WorktreeLease, GitError> {
        let trimmed_ref = git_ref.trim();
        if trimmed_ref.is_empty() || trimmed_ref.starts_with('-') {
            return Err(GitError::CommandFailed {
                cmd: "git rev-parse".to_string(),
                stderr: format!("invalid git ref '{git_ref}'"),
            });
        }
        let toplevel_raw = run_git(repo_root, &["rev-parse", "--show-toplevel"])
            .map_err(|_| GitError::NotGitRepo(repo_root.to_path_buf()))?;
        let canonical_root = PathBuf::from(toplevel_raw.trim());
        let commit_spec = format!("{trimmed_ref}^{{commit}}");
        let base_commit_sha = run_git(&canonical_root, &["rev-parse", &commit_spec])?
            .trim()
            .to_string();

        let repo_hash = short_sha256_hex(canonical_root.to_string_lossy().as_bytes(), 12);
        let safe_thread = sanitize_token(thread_id, "thr", 48);
        let safe_slug = sanitize_token(slug, "task", 32);
        let short_id: String = safe_thread.chars().take(8).collect();
        let branch_name = format!("saif/{safe_slug}-{short_id}");

        let worktree_base = saif_bot_home.join("worktrees").join(&repo_hash);
        fs::create_dir_all(&worktree_base).map_err(|source| GitError::Io {
            path: worktree_base.clone(),
            source,
        })?;
        let worktree_path = worktree_base.join(&safe_thread);
        let env_file_path = worktree_base.join(format!("{safe_thread}.env"));

        let wt_str = worktree_path.to_string_lossy().into_owned();
        run_git(
            &canonical_root,
            &[
                "worktree",
                "add",
                "-b",
                &branch_name,
                &wt_str,
                &base_commit_sha,
            ],
        )?;

        let allocator = PortAllocator::default();
        let port_base = allocator.allocate(used_ports)?;
        let lease = WorktreeLease {
            thread_id: thread_id.to_string(),
            repo_root: canonical_root,
            worktree_path,
            branch_name,
            base_commit_sha,
            port_base,
            port_span: allocator.stride,
            env_file_path: env_file_path.clone(),
        };

        let mut env_body = String::new();
        for (k, v) in lease.env_vars() {
            env_body.push_str(&format!("{k}={v}\n"));
        }
        atomic_write_bytes(&env_file_path, env_body.as_bytes(), true).map_err(|source| {
            GitError::Io {
                path: env_file_path,
                source,
            }
        })?;

        Ok(lease)
    }

    pub fn prune_worktree(
        repo_root: &Path,
        worktree_path: &Path,
        branch_name: &str,
        delete_branch: bool,
    ) -> Result<(), GitError> {
        if worktree_path.exists() {
            let wt_str = worktree_path.to_string_lossy().into_owned();
            run_git(repo_root, &["worktree", "remove", "--force", &wt_str])?;
        }
        let _ = run_git(repo_root, &["worktree", "prune"]);
        if delete_branch && !branch_name.trim().is_empty() {
            let _ = run_git(repo_root, &["branch", "-D", branch_name]);
        }
        if let (Some(parent), Some(stem)) = (worktree_path.parent(), worktree_path.file_name()) {
            let env_sidecar = parent.join(format!("{}.env", stem.to_string_lossy()));
            if env_sidecar.is_file() {
                let _ = fs::remove_file(env_sidecar);
            }
        }
        Ok(())
    }
}

pub fn git_status_short(worktree_path: &Path) -> Result<String, GitError> {
    run_git(worktree_path, &["status", "--short"])
}

/// Verify `commit_sha` exists in `repo_root`, fetching `origin` once if configured and initially absent.
pub fn ensure_commit_available(repo_root: &Path, commit_sha: &str) -> Result<bool, GitError> {
    let trimmed = commit_sha.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || !trimmed.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok(false);
    }
    let spec = format!("{trimmed}^{{commit}}");
    if run_git(repo_root, &["cat-file", "-e", &spec]).is_ok() {
        return Ok(true);
    }
    if run_git(repo_root, &["remote", "get-url", "origin"]).is_ok() {
        let _ = run_git(repo_root, &["fetch", "--quiet", "origin"]);
        if run_git(repo_root, &["cat-file", "-e", &spec]).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn run_git(cwd: &Path, args: &[&str]) -> Result<String, GitError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|source| GitError::Io {
            path: cwd.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(GitError::CommandFailed {
            cmd: format!("git {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn short_sha256_hex(bytes: &[u8], hex_len: usize) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest).chars().take(hex_len).collect()
}

fn sanitize_token(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tempfile::TempDir;

    pub(crate) fn init_temp_git_repo(dir: &Path) {
        Command::new("git")
            .arg("init")
            .arg(dir)
            .output()
            .expect("git init");
        fs::write(dir.join("README.md"), "# demo\n").unwrap();
        Command::new("git")
            .args(["-C", dir.to_str().unwrap(), "add", "README.md"])
            .output()
            .unwrap();
        let commit = Command::new("git")
            .args([
                "-C",
                dir.to_str().unwrap(),
                "-c",
                "user.name=Ridlo Abelian",
                "-c",
                "user.email=ridlofalaky@gmail.com",
                "commit",
                "-m",
                "init",
            ])
            .output()
            .unwrap();
        assert!(commit.status.success());
    }

    #[test]
    fn creates_isolated_worktree_allocates_unique_ports_and_prunes() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_temp_git_repo(&repo);

        let home = tmp.path().join("saif-bot-home");
        let lease1 =
            WorktreeManager::create_worktree(&home, &repo, "thr-001", "Fix Auth!", &[]).unwrap();
        assert!(lease1.worktree_path.is_dir());
        assert!(lease1.env_file_path.is_file());
        assert!(lease1.branch_name.starts_with("saif/fix-auth-"));
        assert!(git_status_short(&lease1.worktree_path)
            .unwrap()
            .trim()
            .is_empty());

        let lease2 = WorktreeManager::create_worktree(
            &home,
            &repo,
            "thr-002",
            "Second Task",
            &[lease1.port_base],
        )
        .unwrap();
        assert!(
            lease2.port_base >= lease1.port_base + 10 || lease2.port_base + 10 <= lease1.port_base
        );

        WorktreeManager::prune_worktree(
            &lease1.repo_root,
            &lease1.worktree_path,
            &lease1.branch_name,
            true,
        )
        .unwrap();
        assert!(!lease1.worktree_path.exists());
        assert!(!lease1.env_file_path.exists());
    }
}
