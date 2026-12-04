use crate::error::GitError;
use crate::worktree::run_git;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use saif_bot_core::{atomic_write_bytes, is_forbidden_migration_path, redact_sensitive_text};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use tar::{Archive, Builder, EntryType, Header};

/// Strict `50 MiB` hard ceiling for `Move Thread` patch bundles.
pub const MAX_MIGRATION_BUNDLE_BYTES: usize = 52_428_800;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchBundleMeta {
    pub thread_id: String,
    pub base_commit_sha: String,
    pub remote_origin_url: Option<String>,
    pub included_files: Vec<String>,
    pub blocked_files: Vec<String>,
    pub patch_sha256: String,
    pub bundle_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPatchBundle {
    pub meta: PatchBundleMeta,
    pub thread_snapshot_json: String,
}

/// Export uncommitted modifications and safe untracked files into a `< 50 MiB` `.tar.gz` bundle,
/// excluding `.env*`, keys, credentials, and build caches while failing closed on embedded secrets.
pub fn export_clean_patch_bundle(
    worktree_path: &Path,
    thread_id: &str,
    thread_snapshot_json: &str,
    output_tar_gz: &Path,
) -> Result<PatchBundleMeta, GitError> {
    let base_commit_sha = run_git(worktree_path, &["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    let remote_origin_url = run_git(worktree_path, &["remote", "get-url", "origin"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let modified_raw = git_bytes(worktree_path, &["diff", "--name-only", "-z", "HEAD"])?;
    let untracked_raw = git_bytes(
        worktree_path,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;

    let mut allowed_modified = Vec::new();
    let mut allowed_untracked = Vec::new();
    let mut blocked_set = BTreeSet::new();
    let mut included_set = BTreeSet::new();

    for path in split_nul_paths(&modified_raw) {
        if is_forbidden_migration_path(&path) {
            blocked_set.insert(path);
        } else {
            included_set.insert(path.clone());
            allowed_modified.push(path);
        }
    }
    for path in split_nul_paths(&untracked_raw) {
        if is_forbidden_migration_path(&path) {
            blocked_set.insert(path);
        } else {
            included_set.insert(path.clone());
            allowed_untracked.push(path);
        }
    }

    let uncommitted_patch = if allowed_modified.is_empty() {
        Vec::new()
    } else {
        let mut args: Vec<&str> = vec!["diff", "--binary", "HEAD", "--"];
        for p in &allowed_modified {
            args.push(p.as_str());
        }
        git_bytes(worktree_path, &args)?
    };

    if let Ok(patch_text) = std::str::from_utf8(&uncommitted_patch) {
        if redact_sensitive_text(patch_text) != patch_text {
            return Err(GitError::SecretDetectedInPatch {
                detail: "uncommitted git diff matched a sensitive token/secret pattern".into(),
            });
        }
    }

    let mut untracked_payloads: Vec<(String, Vec<u8>)> =
        Vec::with_capacity(allowed_untracked.len());
    let mut running_raw_bytes = uncommitted_patch
        .len()
        .saturating_add(thread_snapshot_json.len());
    for rel in &allowed_untracked {
        let full_path = worktree_path.join(rel);
        if !full_path.is_file() {
            continue;
        }
        let bytes = fs::read(&full_path).map_err(|source| GitError::Io {
            path: full_path,
            source,
        })?;
        running_raw_bytes = running_raw_bytes.saturating_add(bytes.len());
        if running_raw_bytes >= MAX_MIGRATION_BUNDLE_BYTES {
            return Err(GitError::BundleTooLarge {
                bytes: running_raw_bytes,
                max_bytes: MAX_MIGRATION_BUNDLE_BYTES,
            });
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if redact_sensitive_text(text) != text {
                return Err(GitError::SecretDetectedInPatch {
                    detail: format!(
                        "untracked file '{rel}' matched a sensitive token/secret pattern"
                    ),
                });
            }
        }
        untracked_payloads.push((rel.clone(), bytes));
    }

    let redacted_snapshot = redact_sensitive_text(thread_snapshot_json);
    let mut meta = PatchBundleMeta {
        thread_id: thread_id.to_string(),
        base_commit_sha,
        remote_origin_url,
        included_files: included_set.into_iter().collect(),
        blocked_files: blocked_set.into_iter().collect(),
        patch_sha256: String::new(),
        bundle_bytes: 0,
    };

    let meta_json_bytes = serde_json::to_vec_pretty(&meta)?;
    let compressed_buf = Vec::new();
    let encoder = GzEncoder::new(compressed_buf, Compression::default());
    let mut builder = Builder::new(encoder);

    append_tar_bytes(&mut builder, "meta.json", &meta_json_bytes)?;
    append_tar_bytes(
        &mut builder,
        "thread_snapshot.json",
        redacted_snapshot.as_bytes(),
    )?;
    append_tar_bytes(&mut builder, "uncommitted.patch", &uncommitted_patch)?;
    for (rel, bytes) in &untracked_payloads {
        let tar_path = format!("untracked/{rel}");
        append_tar_bytes(&mut builder, &tar_path, bytes)?;
    }

    let encoder = builder.into_inner().map_err(|source| GitError::Io {
        path: output_tar_gz.to_path_buf(),
        source,
    })?;
    let archive_bytes = encoder.finish().map_err(|source| GitError::Io {
        path: output_tar_gz.to_path_buf(),
        source,
    })?;

    if archive_bytes.len() >= MAX_MIGRATION_BUNDLE_BYTES {
        return Err(GitError::BundleTooLarge {
            bytes: archive_bytes.len(),
            max_bytes: MAX_MIGRATION_BUNDLE_BYTES,
        });
    }

    meta.bundle_bytes = archive_bytes.len();
    meta.patch_sha256 = hex::encode(Sha256::digest(&archive_bytes));

    atomic_write_bytes(output_tar_gz, &archive_bytes, false).map_err(|source| GitError::Io {
        path: output_tar_gz.to_path_buf(),
        source,
    })?;

    Ok(meta)
}

/// Verify SHA-256, `< 50 MiB` bound, entry path safety, and `base_commit_sha`, then apply
/// `uncommitted.patch` + safe untracked files onto `target_worktree`.
pub fn verify_and_apply_patch_bundle(
    target_worktree: &Path,
    bundle_tar_gz: &Path,
    expected_sha256: &str,
) -> Result<PatchBundleMeta, GitError> {
    let applied = verify_and_apply_patch_bundle_with_snapshot(
        target_worktree,
        bundle_tar_gz,
        expected_sha256,
    )?;
    Ok(applied.meta)
}

/// Same as `verify_and_apply_patch_bundle`, also returning the redacted `thread_snapshot.json`
/// extracted from the bundle for SQLite hydration on the destination node.
pub fn verify_and_apply_patch_bundle_with_snapshot(
    target_worktree: &Path,
    bundle_tar_gz: &Path,
    expected_sha256: &str,
) -> Result<AppliedPatchBundle, GitError> {
    let archive_bytes = fs::read(bundle_tar_gz).map_err(|source| GitError::Io {
        path: bundle_tar_gz.to_path_buf(),
        source,
    })?;
    if archive_bytes.len() >= MAX_MIGRATION_BUNDLE_BYTES {
        return Err(GitError::BundleTooLarge {
            bytes: archive_bytes.len(),
            max_bytes: MAX_MIGRATION_BUNDLE_BYTES,
        });
    }

    let actual_sha = hex::encode(Sha256::digest(&archive_bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(GitError::ChecksumMismatch {
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }

    let decoder = GzDecoder::new(Cursor::new(&archive_bytes));
    let mut archive = Archive::new(decoder);

    let mut meta: Option<PatchBundleMeta> = None;
    let mut snapshot_json: Option<String> = None;
    let mut patch_bytes: Vec<u8> = Vec::new();
    let mut untracked_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    let entries = archive.entries().map_err(|source| GitError::Io {
        path: bundle_tar_gz.to_path_buf(),
        source,
    })?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|source| GitError::Io {
            path: bundle_tar_gz.to_path_buf(),
            source,
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type != EntryType::Regular {
            return Err(GitError::ForbiddenBundleEntry(format!(
                "non-regular tar entry type: {entry_type:?}"
            )));
        }

        let rel_path = entry
            .path()
            .map_err(|source| GitError::Io {
                path: bundle_tar_gz.to_path_buf(),
                source,
            })?
            .into_owned();
        validate_safe_relative_path(&rel_path)?;
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).map_err(|source| GitError::Io {
            path: bundle_tar_gz.to_path_buf(),
            source,
        })?;

        if rel_str == "meta.json" {
            meta = Some(serde_json::from_slice(&buf)?);
        } else if rel_str == "thread_snapshot.json" {
            let text = String::from_utf8(buf).map_err(|_| {
                GitError::ForbiddenBundleEntry("thread_snapshot.json is not valid UTF-8".into())
            })?;
            snapshot_json = Some(redact_sensitive_text(&text));
        } else if rel_str == "uncommitted.patch" {
            if let Ok(text) = std::str::from_utf8(&buf) {
                if redact_sensitive_text(text) != text {
                    return Err(GitError::SecretDetectedInPatch {
                        detail: "incoming patch matched sensitive secret pattern".into(),
                    });
                }
            }
            patch_bytes = buf;
        } else if let Some(sub) = rel_str.strip_prefix("untracked/") {
            if is_forbidden_migration_path(sub) {
                return Err(GitError::ForbiddenBundleEntry(sub.to_string()));
            }
            if let Ok(text) = std::str::from_utf8(&buf) {
                if redact_sensitive_text(text) != text {
                    return Err(GitError::SecretDetectedInPatch {
                        detail: format!("incoming untracked file '{sub}' matched secret pattern"),
                    });
                }
            }
            untracked_files.push((PathBuf::from(sub), buf));
        } else {
            return Err(GitError::ForbiddenBundleEntry(rel_str));
        }
    }

    let mut parsed_meta = meta.ok_or_else(|| {
        GitError::ForbiddenBundleEntry("missing meta.json in migration bundle".into())
    })?;
    let thread_snapshot_json = snapshot_json.ok_or_else(|| {
        GitError::ForbiddenBundleEntry("missing thread_snapshot.json in migration bundle".into())
    })?;
    parsed_meta.patch_sha256 = actual_sha;
    parsed_meta.bundle_bytes = archive_bytes.len();

    let head_sha = run_git(target_worktree, &["rev-parse", "HEAD"])?
        .trim()
        .to_string();
    if head_sha != parsed_meta.base_commit_sha {
        return Err(GitError::BaseCommitMismatch {
            expected: parsed_meta.base_commit_sha,
            actual: head_sha,
        });
    }

    if !patch_bytes.is_empty() {
        // Write temp patch outside target_worktree because in a `git worktree` `.git` is a file.
        let patch_dir = bundle_tar_gz
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let abs_patch_dir = fs::canonicalize(&patch_dir).unwrap_or(patch_dir);
        let stem = bundle_tar_gz
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("bundle");
        let patch_tmp = abs_patch_dir.join(format!(".saif_migration_{stem}.patch"));
        fs::write(&patch_tmp, &patch_bytes).map_err(|source| GitError::Io {
            path: patch_tmp.clone(),
            source,
        })?;
        let patch_str = patch_tmp.to_string_lossy().into_owned();
        let apply_res = run_git(
            target_worktree,
            &["apply", "--whitespace=nowarn", &patch_str],
        );
        let _ = fs::remove_file(&patch_tmp);
        apply_res?;
    }

    for (rel, bytes) in untracked_files {
        let dest = target_worktree.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|source| GitError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(&dest, bytes).map_err(|source| GitError::Io { path: dest, source })?;
    }

    Ok(AppliedPatchBundle {
        meta: parsed_meta,
        thread_snapshot_json,
    })
}

fn git_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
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
    Ok(out.stdout)
}

fn split_nul_paths(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

fn append_tar_bytes<W: std::io::Write>(
    builder: &mut Builder<W>,
    path: &str,
    bytes: &[u8],
) -> Result<(), GitError> {
    let mut header = Header::new_gnu();
    header.set_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, bytes)
        .map_err(|source| GitError::Io {
            path: PathBuf::from(path),
            source,
        })
}

fn validate_safe_relative_path(path: &Path) -> Result<(), GitError> {
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(GitError::ForbiddenBundleEntry(
                    path.to_string_lossy().into_owned(),
                ))
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worktree::tests::init_temp_git_repo;
    use tempfile::TempDir;

    #[test]
    fn exports_clean_bundle_excludes_env_and_applies_to_second_repo() {
        let tmp = TempDir::new().unwrap();
        let src_repo = tmp.path().join("src_repo");
        let dst_repo = tmp.path().join("dst_repo");
        fs::create_dir_all(&src_repo).unwrap();
        init_temp_git_repo(&src_repo);

        // Clone src_repo into dst_repo so both share identical base_commit_sha
        let clone = Command::new("git")
            .args([
                "clone",
                src_repo.to_str().unwrap(),
                dst_repo.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(clone.status.success());

        fs::write(src_repo.join("README.md"), "# demo updated\n").unwrap();
        fs::write(src_repo.join("new_module.rs"), "pub fn hi() {}\n").unwrap();
        fs::write(src_repo.join(".env.local"), "JWT=should_not_migrate\n").unwrap();
        fs::create_dir_all(src_repo.join("certs")).unwrap();
        fs::write(src_repo.join("certs/node.pem"), "PRIVATE KEY\n").unwrap();

        let bundle_path = tmp.path().join("migration.tar.gz");
        let meta = export_clean_patch_bundle(
            &src_repo,
            "thr-mig",
            "{\"thread_id\":\"thr-mig\",\"token\":\"sk-ant-secret1234567890\"}",
            &bundle_path,
        )
        .unwrap();

        assert!(meta.included_files.contains(&"README.md".to_string()));
        assert!(meta.included_files.contains(&"new_module.rs".to_string()));
        assert!(meta.blocked_files.contains(&".env.local".to_string()));
        assert!(meta.blocked_files.contains(&"certs/node.pem".to_string()));

        let applied =
            verify_and_apply_patch_bundle(&dst_repo, &bundle_path, &meta.patch_sha256).unwrap();
        assert_eq!(applied.thread_id, "thr-mig");
        assert_eq!(
            fs::read_to_string(dst_repo.join("README.md")).unwrap(),
            "# demo updated\n"
        );
        assert!(dst_repo.join("new_module.rs").is_file());
        assert!(!dst_repo.join(".env.local").exists());
        assert!(!dst_repo.join("certs/node.pem").exists());
    }

    #[test]
    fn rejects_untracked_file_containing_live_secret_pattern() {
        let tmp = TempDir::new().unwrap();
        let src_repo = tmp.path().join("src_repo");
        fs::create_dir_all(&src_repo).unwrap();
        init_temp_git_repo(&src_repo);

        fs::write(
            src_repo.join("notes.txt"),
            "Authorization: Bearer super-secret-bearer-token-123456\n",
        )
        .unwrap();

        let bundle_path = tmp.path().join("bad.tar.gz");
        let err = export_clean_patch_bundle(&src_repo, "thr-bad", "{}", &bundle_path).unwrap_err();
        assert!(matches!(err, GitError::SecretDetectedInPatch { .. }));
    }

    #[test]
    fn applies_patch_bundle_cleanly_onto_git_worktree_and_returns_snapshot() {
        use crate::worktree::WorktreeManager;

        let tmp = TempDir::new().unwrap();
        let src_repo = tmp.path().join("src_repo");
        let dst_repo = tmp.path().join("dst_repo");
        fs::create_dir_all(&src_repo).unwrap();
        init_temp_git_repo(&src_repo);

        let clone = Command::new("git")
            .args([
                "clone",
                src_repo.to_str().unwrap(),
                dst_repo.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(clone.status.success());

        let home_a = tmp.path().join("home-a");
        let home_b = tmp.path().join("home-b");
        let wt_a = WorktreeManager::create_worktree(&home_a, &src_repo, "thr-wt-a", "move-a", &[])
            .unwrap();
        fs::write(wt_a.worktree_path.join("README.md"), "# from worktree\n").unwrap();

        let bundle_path = tmp.path().join("wt_migration.tar.gz");
        let meta = export_clean_patch_bundle(
            &wt_a.worktree_path,
            "thr-wt-a",
            "{\"thread_id\":\"thr-wt-a\",\"token\":\"sk-ant-secret1234567890\"}",
            &bundle_path,
        )
        .unwrap();

        let wt_b = WorktreeManager::create_worktree_at_ref(
            &home_b,
            &dst_repo,
            "thr-wt-b",
            "move-b",
            &meta.base_commit_sha,
            &[],
        )
        .unwrap();
        assert!(wt_b.worktree_path.join(".git").is_file());

        let applied = verify_and_apply_patch_bundle_with_snapshot(
            &wt_b.worktree_path,
            &bundle_path,
            &meta.patch_sha256,
        )
        .unwrap();
        assert_eq!(applied.meta.thread_id, "thr-wt-a");
        assert!(!applied
            .thread_snapshot_json
            .contains("sk-ant-secret1234567890"));
        assert_eq!(
            fs::read_to_string(wt_b.worktree_path.join("README.md")).unwrap(),
            "# from worktree\n"
        );
    }
}
