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

/// Read live Linux `/proc/meminfo`.
pub fn read_host_memory() -> Result<HostMemorySnapshot, GuardError> {
    read_host_memory_from(Path::new("/proc/meminfo"))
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
}
