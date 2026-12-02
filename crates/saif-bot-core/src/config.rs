use crate::domain::HarnessKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

#[cfg(not(target_arch = "wasm32"))]
use std::{env, fs, io, path::Path};
#[cfg(not(target_arch = "wasm32"))]
use uuid::Uuid;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed reading config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed parsing config YAML {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("filesystem config I/O is unavailable on wasm32")]
    UnsupportedTarget,
}

/// RAM-aware admission & MCP hygiene thresholds for `SaifGuard`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    pub safety_reserve_mb: u64,
    pub slim_mcp_threshold_mb: u64,
    pub mcp_warn_mb: f64,
    pub mcp_warn_procs: usize,
    pub allow_slim_mcp: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            safety_reserve_mb: 1024,
            slim_mcp_threshold_mb: 1536,
            mcp_warn_mb: 250.0,
            mcp_warn_procs: 10,
            allow_slim_mcp: true,
        }
    }
}

/// Ordered harness fallback & cooldown parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackChainPolicy {
    pub order: Vec<HarnessKind>,
    pub soft_limit_fraction: f64,
    pub min_cooldown_secs: u64,
    pub max_cooldown_secs: u64,
    pub max_capsules_per_node: usize,
}

impl Default for FallbackChainPolicy {
    fn default() -> Self {
        Self {
            order: vec![
                HarnessKind::Agy,
                HarnessKind::Claude,
                HarnessKind::Codex,
                HarnessKind::SaifAcp,
            ],
            soft_limit_fraction: 0.10,
            min_cooldown_secs: 120,
            max_cooldown_secs: 1800,
            max_capsules_per_node: 5,
        }
    }
}

/// Top-level `saif-bot` configuration (`~/.saif-bot/config.yaml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SaifBotConfig {
    pub mesh_bind_port: u16,
    pub web_bind_addr: String,
    pub shared_gemini_config: Option<PathBuf>,
    pub guard: GuardConfig,
    pub fallback: FallbackChainPolicy,
}

impl Default for SaifBotConfig {
    fn default() -> Self {
        Self {
            mesh_bind_port: 7420,
            web_bind_addr: "127.0.0.1:7421".to_string(),
            shared_gemini_config: default_shared_gemini_config(),
            guard: GuardConfig::default(),
            fallback: FallbackChainPolicy::default(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn default_shared_gemini_config() -> Option<PathBuf> {
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".gemini").join("config"))
}

#[cfg(target_arch = "wasm32")]
fn default_shared_gemini_config() -> Option<PathBuf> {
    None
}

/// Resolve `SAIF_BOT_HOME` honoring CLI override -> `SAIF_BOT_HOME` -> `$HOME/.saif-bot`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_home_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir.to_path_buf();
    }
    if let Some(env_home) = env::var_os("SAIF_BOT_HOME") {
        let trimmed = env_home.to_string_lossy();
        if !trimmed.trim().is_empty() {
            return PathBuf::from(trimmed.trim());
        }
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".saif-bot");
    }
    PathBuf::from(".saif-bot")
}

/// Load `<home>/config.yaml` if present, otherwise return validated defaults.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_or_default_config(home: &Path) -> Result<SaifBotConfig, ConfigError> {
    let cfg_path = home.join("config.yaml");
    if !cfg_path.is_file() {
        return Ok(SaifBotConfig::default());
    }
    let raw = fs::read_to_string(&cfg_path).map_err(|source| ConfigError::Io {
        path: cfg_path.clone(),
        source,
    })?;
    if raw.trim().is_empty() {
        return Ok(SaifBotConfig::default());
    }
    serde_yaml::from_str(&raw).map_err(|source| ConfigError::Yaml {
        path: cfg_path,
        source,
    })
}

/// Atomically write bytes to `path`, enforcing `0o600` permissions on Unix when `secret_0600` is true.
#[cfg(not(target_arch = "wasm32"))]
pub fn atomic_write_bytes(path: &Path, bytes: &[u8], secret_0600: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    if secret_0600 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = secret_0600;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn defaults_match_accepted_prd_decisions() {
        let cfg = SaifBotConfig::default();
        assert_eq!(cfg.mesh_bind_port, 7420);
        assert_eq!(cfg.web_bind_addr, "127.0.0.1:7421");
        assert_eq!(cfg.guard.safety_reserve_mb, 1024);
        assert_eq!(cfg.fallback.max_capsules_per_node, 5);
        assert_eq!(
            cfg.fallback.order,
            vec![
                HarnessKind::Agy,
                HarnessKind::Claude,
                HarnessKind::Codex,
                HarnessKind::SaifAcp
            ]
        );
    }

    #[test]
    fn atomic_write_sets_0600_and_config_loads() {
        let tmp = TempDir::new().expect("tempdir");
        let secret_file = tmp.path().join("nested").join("token.json");
        atomic_write_bytes(&secret_file, b"{\"ok\":true}", true).expect("atomic write");
        assert_eq!(fs::read_to_string(&secret_file).unwrap(), "{\"ok\":true}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let cfg_missing = load_or_default_config(tmp.path()).unwrap();
        assert_eq!(cfg_missing.mesh_bind_port, 7420);
    }
}
