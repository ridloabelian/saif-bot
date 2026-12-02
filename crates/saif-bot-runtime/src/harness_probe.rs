use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Availability & version status for a host CLI tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryProbe {
    pub name: String,
    pub found: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
}

/// Probe host binaries (`agy`, `claude`, `codex`, `saif-acp`, `tailscale`, `git`).
pub fn probe_local_binaries() -> Vec<BinaryProbe> {
    ["agy", "claude", "codex", "saif-acp", "tailscale", "git"]
        .into_iter()
        .map(probe_one_binary)
        .collect()
}

pub fn resolve_binary_path(name: &str) -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local").join("bin").join(name);
        if local_bin.is_file() {
            return Some(local_bin);
        }
    }
    None
}

fn probe_one_binary(name: &str) -> BinaryProbe {
    let Some(path) = resolve_binary_path(name) else {
        return BinaryProbe {
            name: name.to_string(),
            found: false,
            path: None,
            version: None,
        };
    };

    let arg = match name {
        "tailscale" => "version",
        _ => "--version",
    };

    let version = run_version_cmd(&path, arg);
    BinaryProbe {
        name: name.to_string(),
        found: true,
        path: Some(path),
        version,
    }
}

fn run_version_cmd(path: &Path, arg: &str) -> Option<String> {
    let out = Command::new(path).arg(arg).output().ok()?;
    let combined = if out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_standard_git_binary() {
        let probes = probe_local_binaries();
        assert_eq!(probes.len(), 6);
        let git_probe = probes.iter().find(|p| p.name == "git").unwrap();
        assert!(git_probe.found);
        assert!(git_probe.path.is_some());
    }
}
