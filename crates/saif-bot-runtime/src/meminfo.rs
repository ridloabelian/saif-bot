use crate::guard::GuardError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Snapshot of host memory counters parsed directly from `/proc/meminfo` (in KiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMemorySnapshot {
    pub total_kb: u64,
    pub free_kb: u64,
    pub available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

impl HostMemorySnapshot {
    pub fn total_mb(&self) -> u64 {
        self.total_kb / 1024
    }

    pub fn free_mb(&self) -> u64 {
        self.free_kb / 1024
    }

    pub fn available_mb(&self) -> u64 {
        self.available_kb / 1024
    }

    pub fn swap_total_mb(&self) -> u64 {
        self.swap_total_kb / 1024
    }

    pub fn swap_free_mb(&self) -> u64 {
        self.swap_free_kb / 1024
    }
}

/// Parse `/proc/meminfo` key-value lines cleanly in pure Rust.
pub fn parse_proc_meminfo(content: &str) -> Result<HostMemorySnapshot, GuardError> {
    let mut total_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;
    let mut available_kb: Option<u64> = None;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok());
        let Some(kb) = value else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kb = Some(kb),
            "MemFree" => free_kb = Some(kb),
            "MemAvailable" => available_kb = Some(kb),
            "SwapTotal" => swap_total_kb = kb,
            "SwapFree" => swap_free_kb = kb,
            _ => {}
        }
    }

    let total = total_kb.ok_or_else(|| GuardError::MemInfoParse("missing MemTotal".into()))?;
    let free = free_kb.unwrap_or(0);
    let available = available_kb.unwrap_or(free);

    Ok(HostMemorySnapshot {
        total_kb: total,
        free_kb: free,
        available_kb: available,
        swap_total_kb,
        swap_free_kb,
    })
}

/// Read live host memory counters (`/proc/meminfo` on Linux, `sysctl` + `vm_stat` on macOS).
pub fn read_host_memory() -> Result<HostMemorySnapshot, GuardError> {
    #[cfg(target_os = "macos")]
    {
        use std::path::PathBuf;

        let sysctl_out = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .map_err(|source| GuardError::Io {
                path: PathBuf::from("sysctl"),
                source,
            })?;
        if !sysctl_out.status.success() {
            return Err(GuardError::MemInfoParse(format!(
                "sysctl hw.memsize failed: {}",
                String::from_utf8_lossy(&sysctl_out.stderr).trim()
            )));
        }
        let total_bytes: u64 = String::from_utf8_lossy(&sysctl_out.stdout)
            .trim()
            .parse()
            .map_err(|e| GuardError::MemInfoParse(format!("invalid hw.memsize: {e}")))?;

        let vm_out = std::process::Command::new("vm_stat")
            .output()
            .map_err(|source| GuardError::Io {
                path: PathBuf::from("vm_stat"),
                source,
            })?;
        if !vm_out.status.success() {
            return Err(GuardError::MemInfoParse(format!(
                "vm_stat failed: {}",
                String::from_utf8_lossy(&vm_out.stderr).trim()
            )));
        }
        parse_macos_memory(total_bytes, &String::from_utf8_lossy(&vm_out.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        read_host_memory_from(Path::new("/proc/meminfo"))
    }
}

/// Parse macOS `sysctl -n hw.memsize` + `vm_stat` output (supports 4 KiB Intel and 16 KiB Apple Silicon pages).
pub fn parse_macos_memory(
    total_bytes: u64,
    vm_stat_output: &str,
) -> Result<HostMemorySnapshot, GuardError> {
    if total_bytes == 0 {
        return Err(GuardError::MemInfoParse(
            "missing or zero macOS hw.memsize".into(),
        ));
    }

    let mut page_size: u64 = 4096;
    let mut pages_free: u64 = 0;
    let mut pages_inactive: u64 = 0;
    let mut pages_speculative: u64 = 0;
    let mut pages_purgeable: u64 = 0;

    for line in vm_stat_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.split("page size of ").nth(1) {
            if let Some(bytes_str) = rest.split_whitespace().next() {
                if let Ok(ps) = bytes_str.parse::<u64>() {
                    if ps > 0 {
                        page_size = ps;
                    }
                }
            }
            continue;
        }
        let Some((key, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let Some(pages) = val_raw.trim().trim_end_matches('.').parse::<u64>().ok() else {
            continue;
        };
        match key.trim() {
            "Pages free" => pages_free = pages,
            "Pages inactive" => pages_inactive = pages,
            "Pages speculative" => pages_speculative = pages,
            "Pages purgeable" => pages_purgeable = pages,
            _ => {}
        }
    }

    let total_kb = total_bytes / 1024;
    let free_kb = (u128::from(pages_free) * u128::from(page_size) / 1024) as u64;
    let reclaimable_pages = pages_free
        .saturating_add(pages_inactive)
        .saturating_add(pages_speculative)
        .saturating_add(pages_purgeable);
    let available_kb =
        ((u128::from(reclaimable_pages) * u128::from(page_size) / 1024) as u64).min(total_kb);

    Ok(HostMemorySnapshot {
        total_kb,
        free_kb,
        available_kb,
        swap_total_kb: 0,
        swap_free_kb: 0,
    })
}

pub fn read_host_memory_from(path: &Path) -> Result<HostMemorySnapshot, GuardError> {
    let raw = fs::read_to_string(path).map_err(|source| GuardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_proc_meminfo(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_meminfo_values() {
        let raw = "\
MemTotal:        7806868 kB
MemFree:          322564 kB
MemAvailable:    5994888 kB
Buffers:          298240 kB
Cached:          4972568 kB
SwapTotal:       2035708 kB
SwapFree:        1340936 kB
";
        let snap = parse_proc_meminfo(raw).unwrap();
        assert_eq!(snap.total_mb(), 7623);
        assert_eq!(snap.available_mb(), 5854);
        assert_eq!(snap.free_mb(), 315);
        assert_eq!(snap.swap_total_mb(), 1987);
        assert_eq!(snap.swap_free_mb(), 1309);
    }

    #[test]
    fn rejects_empty_meminfo() {
        assert!(parse_proc_meminfo("").is_err());
    }

    #[test]
    fn parses_macos_vm_stat_apple_silicon_pages() {
        let vm_stat = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               102400.
Pages active:                             300000.
Pages inactive:                           204800.
Pages speculative:                         12800.
Pages throttled:                               0.
Pages wired down:                         150000.
Pages purgeable:                           40960.
";
        // 16 GiB total = 17_179_869_184 bytes
        let snap = parse_macos_memory(16 * 1024 * 1024 * 1024, vm_stat).unwrap();
        assert_eq!(snap.total_mb(), 16_384);
        // 102400 * 16384 B = 1600 MiB free
        assert_eq!(snap.free_mb(), 1600);
        // (102400 + 204800 + 12800 + 40960) = 360960 pages * 16 KiB = 5640 MiB available
        assert_eq!(snap.available_mb(), 5640);
        assert!(parse_macos_memory(0, vm_stat).is_err());
    }
}
