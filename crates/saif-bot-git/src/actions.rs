use crate::error::GitError;
use crate::worktree::run_git;
use saif_bot_core::is_forbidden_migration_path;
use std::path::Path;
use std::process::Command;

/// Stage targeted paths (or all changes if `paths` is `None`), refusing any forbidden secret/env paths,
/// and create a commit returning the new `HEAD` SHA.
pub fn stage_and_commit(
    worktree_path: &Path,
    paths: Option<&[String]>,
    message: &str,
    author_name: Option<&str>,
    author_email: Option<&str>,
) -> Result<String, GitError> {
    if message.trim().is_empty() {
        return Err(GitError::CommandFailed {
            cmd: "git commit".into(),
            stderr: "commit message cannot be empty".into(),
        });
    }

    match paths {
        Some(list) => {
            if list.is_empty() {
                return Err(GitError::CommandFailed {
                    cmd: "git add".into(),
                    stderr: "explicit path list cannot be empty".into(),
                });
            }
            for p in list {
                if is_forbidden_migration_path(p) {
                    return Err(GitError::ForbiddenBundleEntry(p.clone()));
                }
            }
            let mut args = vec!["add", "--"];
            for p in list {
                args.push(p.as_str());
            }
            run_git(worktree_path, &args)?;
        }
        None => {
            let status_raw = run_git(worktree_path, &["status", "--porcelain"])?;
            for line in status_raw.lines() {
                if line.len() >= 4 {
                    let path_part = line[3..].trim();
                    let target = path_part
                        .split(" -> ")
                        .last()
                        .unwrap_or(path_part)
                        .trim_matches('"');
                    if is_forbidden_migration_path(target) {
                        return Err(GitError::ForbiddenBundleEntry(target.to_string()));
                    }
                }
            }
            run_git(worktree_path, &["add", "-A"])?;
        }
    }

    let staged = run_git(worktree_path, &["diff", "--cached", "--name-only"])?;
    for path in staged.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if is_forbidden_migration_path(path) {
            return Err(GitError::ForbiddenBundleEntry(path.to_string()));
        }
    }

    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(worktree_path);
    if let Some(name) = author_name {
        cmd.arg("-c").arg(format!("user.name={name}"));
    }
    if let Some(email) = author_email {
        cmd.arg("-c").arg(format!("user.email={email}"));
    }
    cmd.args(["commit", "-m", message]);
    let out = cmd.output().map_err(|source| GitError::Io {
        path: worktree_path.to_path_buf(),
        source,
    })?;
    if !out.status.success() {
        return Err(GitError::CommandFailed {
            cmd: "git commit".into(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    Ok(run_git(worktree_path, &["rev-parse", "HEAD"])?
        .trim()
        .to_string())
}

/// Push `branch` to `remote` without ever forcing or rewriting history.
pub fn push_branch(worktree_path: &Path, remote: &str, branch: &str) -> Result<String, GitError> {
    if remote.starts_with('-') || branch.starts_with('-') {
        return Err(GitError::CommandFailed {
            cmd: "git push".into(),
            stderr: "invalid remote or branch name starting with '-'".into(),
        });
    }
    run_git(worktree_path, &["push", "-u", remote, branch])
}

/// Create a GitHub Pull Request via `gh pr create` under strict headless browser guards.
pub fn create_pull_request(
    worktree_path: &Path,
    branch: &str,
    title: &str,
    body: &str,
) -> Result<String, GitError> {
    if branch.trim().is_empty() || branch.starts_with('-') {
        return Err(GitError::CommandFailed {
            cmd: "gh pr create".into(),
            stderr: "invalid branch name".into(),
        });
    }
    if title.trim().is_empty() {
        return Err(GitError::CommandFailed {
            cmd: "gh pr create".into(),
            stderr: "PR title cannot be empty".into(),
        });
    }

    let out = Command::new("gh")
        .current_dir(worktree_path)
        .env("BROWSER", "/bin/true")
        .env("GH_BROWSER", "/bin/true")
        .env("GH_PROMPT_DISABLED", "1")
        .env_remove("DISPLAY")
        .args([
            "pr",
            "create",
            "--head",
            branch.trim(),
            "--title",
            title.trim(),
            "--body",
            body,
        ])
        .output()
        .map_err(|source| GitError::Io {
            path: worktree_path.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(GitError::CommandFailed {
            cmd: "gh pr create".into(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worktree::tests::init_temp_git_repo;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn refuses_staging_env_and_commits_clean_files() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_temp_git_repo(&repo);

        fs::write(repo.join(".env.local"), "API_KEY=secret\n").unwrap();
        let blocked = stage_and_commit(
            &repo,
            None,
            "should block",
            Some("Ridlo Abelian"),
            Some("ridlofalaky@gmail.com"),
        );
        assert!(matches!(blocked, Err(GitError::ForbiddenBundleEntry(_))));
        fs::remove_file(repo.join(".env.local")).unwrap();

        fs::write(repo.join("lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
        let sha = stage_and_commit(
            &repo,
            Some(&["lib.rs".to_string()]),
            "feat: add lib",
            Some("Ridlo Abelian"),
            Some("ridlofalaky@gmail.com"),
        )
        .unwrap();
        assert_eq!(sha.len(), 40);

        let bad_branch = create_pull_request(&repo, "-bad", "Title", "Body").unwrap_err();
        assert!(matches!(bad_branch, GitError::CommandFailed { .. }));
        let empty_title = create_pull_request(&repo, "saif/demo", "   ", "Body").unwrap_err();
        assert!(matches!(empty_title, GitError::CommandFailed { .. }));
    }
}
