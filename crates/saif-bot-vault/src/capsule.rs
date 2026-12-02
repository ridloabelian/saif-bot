use crate::secrets::{apply_headless_browser_guard, SecretScope};
use saif_bot_core::{atomic_write_bytes, HarnessKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CapsuleError {
    #[error("invalid profile_id '{0}': must match ^[a-z0-9][a-z0-9_-]{{0,47}}$")]
    InvalidProfileId(String),
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CapsuleProfileMetadata {
    profile_id: String,
    harness: HarnessKind,
}

/// Resolved filesystem paths for an isolated `LoginProfile` capsule under `~/.saif-bot/capsules/<id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleLayout {
    pub profile_id: String,
    pub harness: HarnessKind,
    pub root_dir: PathBuf,
    pub gemini_dir: Option<PathBuf>,
    pub app_data_dir: Option<PathBuf>,
    pub home_wrapper_dir: Option<PathBuf>,
    pub harness_state_dir: PathBuf,
}

impl CapsuleLayout {
    /// Build scrubbed child environment variables isolating auth/state for this harness.
    pub fn harness_env(
        &self,
        scope: &SecretScope,
        saif_bot_home: &Path,
    ) -> BTreeMap<String, String> {
        let mut env_map = scope.build_child_env(saif_bot_home, &[]);
        apply_headless_browser_guard(&mut env_map);

        match self.harness {
            HarnessKind::Agy => {
                if let Some(home_wrap) = &self.home_wrapper_dir {
                    env_map.insert("HOME".to_string(), home_wrap.to_string_lossy().into_owned());
                }
            }
            HarnessKind::Claude => {
                env_map.insert(
                    "CLAUDE_CONFIG_DIR".to_string(),
                    self.harness_state_dir.to_string_lossy().into_owned(),
                );
            }
            HarnessKind::Codex => {
                env_map.insert(
                    "CODEX_HOME".to_string(),
                    self.harness_state_dir.to_string_lossy().into_owned(),
                );
            }
            HarnessKind::SaifAcp => {
                env_map.insert(
                    "SAIF_HOME".to_string(),
                    self.harness_state_dir.to_string_lossy().into_owned(),
                );
            }
        }
        env_map
    }

    /// Exact CLI arguments for spawning ACP stdio sessions for this capsule.
    pub fn acp_args(&self) -> Vec<String> {
        match self.harness {
            HarnessKind::Agy => {
                let mut args = vec!["acp".to_string(), "--stdio".to_string()];
                if let Some(gdir) = &self.gemini_dir {
                    args.push("--gemini-dir".to_string());
                    args.push(gdir.to_string_lossy().into_owned());
                }
                if let Some(adir) = &self.app_data_dir {
                    args.push("--app-data-dir".to_string());
                    args.push(adir.to_string_lossy().into_owned());
                }
                args
            }
            _ => Vec::new(),
        }
    }

    /// Inspect presence of expected OAuth/auth marker files without reading secret bytes.
    pub fn auth_present(&self) -> bool {
        match self.harness {
            HarnessKind::Agy => self
                .app_data_dir
                .as_ref()
                .map(|d| d.join("antigravity-oauth-token").is_file())
                .unwrap_or(false),
            HarnessKind::Claude => self.harness_state_dir.join(".credentials.json").is_file(),
            HarnessKind::Codex => self.harness_state_dir.join("auth.json").is_file(),
            HarnessKind::SaifAcp => {
                self.harness_state_dir.join(".env").is_file()
                    || self.harness_state_dir.join("auth.json").is_file()
            }
        }
    }
}

/// Validates `profile_id` against `^[a-z0-9][a-z0-9_-]{0,47}$` to prevent path traversal.
pub fn validate_profile_id(id: &str) -> Result<(), CapsuleError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return Err(CapsuleError::InvalidProfileId(id.to_string()));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(CapsuleError::InvalidProfileId(id.to_string()));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(CapsuleError::InvalidProfileId(id.to_string()));
        }
    }
    Ok(())
}

/// Provisions and inspects isolated `LoginProfile` capsules under `<home>/capsules/<profile_id>/`.
pub struct CapsuleManager;

impl CapsuleManager {
    pub fn provision(
        saif_bot_home: &Path,
        profile_id: &str,
        harness: HarnessKind,
        shared_gemini_config: Option<&Path>,
    ) -> Result<CapsuleLayout, CapsuleError> {
        validate_profile_id(profile_id)?;
        let root_dir = saif_bot_home.join("capsules").join(profile_id);
        create_dir_mode(&root_dir, 0o700)?;

        let layout = match harness {
            HarnessKind::Agy => {
                let gemini_dir = root_dir.join("gemini");
                let app_data_dir = gemini_dir.join("antigravity-cli");
                let config_dir = gemini_dir.join("config");
                let home_wrapper_dir = root_dir.join("home");

                create_dir_mode(&gemini_dir, 0o700)?;
                create_dir_mode(&app_data_dir, 0o700)?;
                create_dir_mode(&config_dir, 0o755)?;
                create_dir_mode(&home_wrapper_dir, 0o700)?;

                if let Some(shared) = shared_gemini_config {
                    let shared_skills = shared.join("skills");
                    if shared_skills.exists() {
                        ensure_symlink(&shared_skills, &config_dir.join("skills"))?;
                    }
                    let shared_mcp = shared.join("mcp_config.json");
                    if shared_mcp.exists() {
                        ensure_symlink(&shared_mcp, &config_dir.join("mcp_config.json"))?;
                    }
                }
                ensure_symlink(Path::new("../gemini"), &home_wrapper_dir.join(".gemini"))?;

                CapsuleLayout {
                    profile_id: profile_id.to_string(),
                    harness,
                    root_dir: root_dir.clone(),
                    gemini_dir: Some(gemini_dir),
                    app_data_dir: Some(app_data_dir.clone()),
                    home_wrapper_dir: Some(home_wrapper_dir),
                    harness_state_dir: app_data_dir,
                }
            }
            HarnessKind::Claude => {
                let state = root_dir.join("claude");
                create_dir_mode(&state, 0o700)?;
                CapsuleLayout {
                    profile_id: profile_id.to_string(),
                    harness,
                    root_dir: root_dir.clone(),
                    gemini_dir: None,
                    app_data_dir: None,
                    home_wrapper_dir: None,
                    harness_state_dir: state,
                }
            }
            HarnessKind::Codex => {
                let state = root_dir.join("codex");
                create_dir_mode(&state, 0o700)?;
                CapsuleLayout {
                    profile_id: profile_id.to_string(),
                    harness,
                    root_dir: root_dir.clone(),
                    gemini_dir: None,
                    app_data_dir: None,
                    home_wrapper_dir: None,
                    harness_state_dir: state,
                }
            }
            HarnessKind::SaifAcp => {
                let state = root_dir.join("saif");
                create_dir_mode(&state, 0o700)?;
                CapsuleLayout {
                    profile_id: profile_id.to_string(),
                    harness,
                    root_dir: root_dir.clone(),
                    gemini_dir: None,
                    app_data_dir: None,
                    home_wrapper_dir: None,
                    harness_state_dir: state,
                }
            }
        };

        let meta = CapsuleProfileMetadata {
            profile_id: profile_id.to_string(),
            harness,
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)?;
        atomic_write_bytes(&root_dir.join(".profile.json"), &meta_bytes, true).map_err(
            |source| CapsuleError::Io {
                path: root_dir.join(".profile.json"),
                source,
            },
        )?;

        Ok(layout)
    }

    pub fn layout_for(
        capsule_root: &Path,
        profile_id: &str,
        harness: HarnessKind,
    ) -> CapsuleLayout {
        match harness {
            HarnessKind::Agy => {
                let gemini_dir = capsule_root.join("gemini");
                let app_data_dir = gemini_dir.join("antigravity-cli");
                let home_wrapper_dir = capsule_root.join("home");
                CapsuleLayout {
                    profile_id: profile_id.to_string(),
                    harness,
                    root_dir: capsule_root.to_path_buf(),
                    gemini_dir: Some(gemini_dir),
                    app_data_dir: Some(app_data_dir.clone()),
                    home_wrapper_dir: Some(home_wrapper_dir),
                    harness_state_dir: app_data_dir,
                }
            }
            HarnessKind::Claude => CapsuleLayout {
                profile_id: profile_id.to_string(),
                harness,
                root_dir: capsule_root.to_path_buf(),
                gemini_dir: None,
                app_data_dir: None,
                home_wrapper_dir: None,
                harness_state_dir: capsule_root.join("claude"),
            },
            HarnessKind::Codex => CapsuleLayout {
                profile_id: profile_id.to_string(),
                harness,
                root_dir: capsule_root.to_path_buf(),
                gemini_dir: None,
                app_data_dir: None,
                home_wrapper_dir: None,
                harness_state_dir: capsule_root.join("codex"),
            },
            HarnessKind::SaifAcp => CapsuleLayout {
                profile_id: profile_id.to_string(),
                harness,
                root_dir: capsule_root.to_path_buf(),
                gemini_dir: None,
                app_data_dir: None,
                home_wrapper_dir: None,
                harness_state_dir: capsule_root.join("saif"),
            },
        }
    }
}

fn create_dir_mode(path: &Path, mode: u32) -> Result<(), CapsuleError> {
    fs::create_dir_all(path).map_err(|source| CapsuleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|source| {
            CapsuleError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn ensure_symlink(target: &Path, link_path: &Path) -> Result<(), CapsuleError> {
    if let Ok(meta) = fs::symlink_metadata(link_path) {
        if meta.file_type().is_symlink() {
            fs::remove_file(link_path).map_err(|source| CapsuleError::Io {
                path: link_path.to_path_buf(),
                source,
            })?;
        } else {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path).map_err(|source| CapsuleError::Io {
            path: link_path.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = target;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_profile_ids() {
        assert!(validate_profile_id("agy-01").is_ok());
        assert!(validate_profile_id("claude_pro_2").is_ok());
        assert!(validate_profile_id("../escape").is_err());
        assert!(validate_profile_id("-leading-dash").is_err());
        assert!(validate_profile_id("Upper").is_err());
        assert!(validate_profile_id("").is_err());
    }

    #[test]
    fn provisions_agy_capsule_with_symlinks_and_acp_flags() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("saif-bot-home");
        let shared = tmp.path().join("shared-gemini-config");
        fs::create_dir_all(shared.join("skills")).unwrap();
        fs::write(shared.join("mcp_config.json"), "{}").unwrap();

        let layout =
            CapsuleManager::provision(&home, "agy-01", HarnessKind::Agy, Some(&shared)).unwrap();
        assert!(!layout.auth_present());
        let gdir = layout.gemini_dir.as_ref().unwrap();
        let adir = layout.app_data_dir.as_ref().unwrap();
        assert!(gdir.join("config").join("skills").is_symlink());
        assert!(gdir.join("config").join("mcp_config.json").is_symlink());
        assert!(layout
            .home_wrapper_dir
            .as_ref()
            .unwrap()
            .join(".gemini")
            .is_symlink());

        let args = layout.acp_args();
        assert_eq!(args[0], "acp");
        assert_eq!(args[1], "--stdio");
        assert_eq!(args[2], "--gemini-dir");
        assert_eq!(args[4], "--app-data-dir");

        fs::write(adir.join("antigravity-oauth-token"), "token").unwrap();
        assert!(layout.auth_present());

        let env_map = layout.harness_env(&SecretScope::empty(false, true), &home);
        assert_eq!(env_map.get("BROWSER").map(String::as_str), Some("true"));
        assert_eq!(
            env_map.get("HOME").map(String::as_str),
            Some(layout.home_wrapper_dir.unwrap().to_string_lossy().as_ref())
        );
    }
}
