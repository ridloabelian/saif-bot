use saif_bot_core::atomic_write_bytes;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const SENSITIVE_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GROQ_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "TELEGRAM_BOT_TOKEN",
    "DISCORD_BOT_TOKEN",
    "SLACK_BOT_TOKEN",
    "SLACK_APP_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "VAULT_TOKEN",
    "BW_SESSION",
    "HERMES_HOME",
    "SAIF_HOME",
    "SAIF_BOT_MESH_SECRET",
    "SAIF_BOT_VAPID_PRIVATE_KEY",
];

pub const SENSITIVE_ENV_PREFIXES: &[&str] = &[
    "SAIF_INTERNAL_",
    "SAIF_BOT_INTERNAL_",
    "SAIF_BOT_VAPID_",
    "SAIF_BOT_MESH_",
    "TELEGRAM_",
    "DISCORD_",
    "SLACK_",
];

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("fail-closed secret miss for '{key}' under isolated scope")]
    FailClosedMiss { key: String },
}

/// Fail-closed per-profile / per-node secret container.
/// When `multiplex_active && !is_default`, lookups never fall back to host process `std::env::var`.
#[derive(Debug, Clone)]
pub struct SecretScope {
    values: BTreeMap<String, String>,
    is_default: bool,
    multiplex_active: bool,
}

impl SecretScope {
    pub fn empty(is_default: bool, multiplex_active: bool) -> Self {
        Self {
            values: BTreeMap::new(),
            is_default,
            multiplex_active,
        }
    }

    pub fn from_map(
        values: BTreeMap<String, String>,
        is_default: bool,
        multiplex_active: bool,
    ) -> Self {
        Self {
            values,
            is_default,
            multiplex_active,
        }
    }

    pub fn load_from_home(home_dir: &Path, is_default: bool, multiplex_active: bool) -> Self {
        let env_path = home_dir.join(".env");
        let mut values = BTreeMap::new();
        if let Ok(iter) = dotenvy::from_path_iter(&env_path) {
            for item in iter.flatten() {
                values.insert(item.0, item.1);
            }
        }
        Self {
            values,
            is_default,
            multiplex_active,
        }
    }

    pub fn get_secret(&self, key: &str) -> Option<String> {
        if let Some(val) = self.values.get(key) {
            if !val.trim().is_empty() {
                return Some(val.clone());
            }
        }
        if self.multiplex_active && !self.is_default {
            return None;
        }
        env::var(key).ok().filter(|v| !v.trim().is_empty())
    }

    pub fn require_secret(&self, key: &str) -> Result<String, SecretError> {
        self.get_secret(key)
            .ok_or_else(|| SecretError::FailClosedMiss {
                key: key.to_string(),
            })
    }

    /// Build a scrubbed child environment for spawned harness processes, stripping ambient API keys
    /// and cross-profile credentials unless explicitly listed in `passthrough_vars`.
    pub fn build_child_env(
        &self,
        saif_bot_home: &Path,
        passthrough_vars: &[String],
    ) -> BTreeMap<String, String> {
        let allow_set: HashSet<&str> = passthrough_vars.iter().map(String::as_str).collect();
        let mut child = BTreeMap::new();

        for (k, v) in env::vars() {
            if allow_set.contains(k.as_str()) {
                child.insert(k, v);
                continue;
            }
            if self.values.contains_key(&k) || is_sensitive_var(&k) {
                continue;
            }
            child.insert(k, v);
        }

        for key in passthrough_vars {
            if let Some(val) = self.get_secret(key) {
                child.insert(key.clone(), val);
            }
        }

        child.insert(
            "SAIF_BOT_HOME".to_string(),
            saif_bot_home.to_string_lossy().into_owned(),
        );
        child
    }

    /// Persist `key=value` into `<home>/.env` atomically with `0600` Unix permissions.
    pub fn write_secret_to_env(home_dir: &Path, key: &str, value: &str) -> std::io::Result<()> {
        fs::create_dir_all(home_dir)?;
        let path = home_dir.join(".env");
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let mut lines: Vec<String> = Vec::new();
        let mut replaced = false;
        for line in existing.lines() {
            if let Some((k, _)) = line.split_once('=') {
                if k.trim() == key {
                    lines.push(format!("{key}={value}"));
                    replaced = true;
                    continue;
                }
            }
            lines.push(line.to_string());
        }
        if !replaced {
            lines.push(format!("{key}={value}"));
        }
        let body = lines.join("\n") + "\n";
        atomic_write_bytes(&path, body.as_bytes(), true)
    }
}

/// Prevent headless `agy acp --login` or OAuth helpers from blocking on `xdg-open`.
pub fn apply_headless_browser_guard(env_map: &mut BTreeMap<String, String>) {
    env_map.insert("BROWSER".to_string(), "true".to_string());
}

fn is_sensitive_var(key: &str) -> bool {
    if SENSITIVE_ENV_VARS.contains(&key) {
        return true;
    }
    if SENSITIVE_ENV_PREFIXES.iter().any(|p| key.starts_with(p)) {
        return true;
    }
    let upper = key.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_BOT_TOKEN")
        || upper.ends_with("_APP_SECRET")
        || upper.ends_with("_SECRET_KEY")
        || upper.ends_with("_ACCESS_TOKEN")
        || upper.ends_with("_AUTH_TOKEN")
        || upper.ends_with("_SESSION_TOKEN")
        || upper.ends_with("_BEARER_TOKEN")
        || upper.ends_with("_PRIVATE_KEY")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn fail_closed_multiplex_blocks_ambient_env_and_scrubs_child() {
        let mut map = BTreeMap::new();
        map.insert("CUSTOM_SECRET_KEY".to_string(), "isolated".to_string());
        let scope = SecretScope::from_map(map, false, true);

        // PATH exists in ambient env, while HOME/USER or sensitive vars are governed by scope.
        assert_eq!(
            scope.get_secret("CUSTOM_SECRET_KEY").as_deref(),
            Some("isolated")
        );
        assert!(scope.get_secret("PATH").is_none());

        let tmp = TempDir::new().unwrap();
        let mut child = scope.build_child_env(tmp.path(), &["CUSTOM_SECRET_KEY".to_string()]);
        apply_headless_browser_guard(&mut child);
        assert_eq!(
            child.get("CUSTOM_SECRET_KEY").map(String::as_str),
            Some("isolated")
        );
        assert_eq!(child.get("BROWSER").map(String::as_str), Some("true"));
        assert!(!child.contains_key("OPENAI_API_KEY"));
    }

    #[test]
    fn write_secret_creates_0600_env_file() {
        let tmp = TempDir::new().unwrap();
        SecretScope::write_secret_to_env(tmp.path(), "DEMO_TOKEN", "abc123").unwrap();
        SecretScope::write_secret_to_env(tmp.path(), "DEMO_TOKEN", "xyz789").unwrap();
        let loaded = SecretScope::load_from_home(tmp.path(), false, true);
        assert_eq!(loaded.get_secret("DEMO_TOKEN").as_deref(), Some("xyz789"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(tmp.path().join(".env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
