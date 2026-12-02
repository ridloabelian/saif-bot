use chrono::DateTime;
use saif_bot_core::{AccountState, DomainError, QuotaBucket};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum QuotaError {
    #[error("failed parsing `agy usage --json` output: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unexpected command status '{0}' in `agy usage --json`")]
    UnexpectedStatus(String),
    #[error(transparent)]
    Domain(#[from] DomainError),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyTokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub cache_read_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgyUsageReport {
    pub status: String,
    pub usage: AgyTokenUsage,
    pub buckets: Vec<QuotaBucket>,
}

#[derive(Debug, Deserialize)]
struct RawUsagePayload {
    status: String,
    #[serde(default)]
    usage: RawTokenUsage,
    command: RawCommandBlock,
}

#[derive(Debug, Default, Deserialize)]
struct RawTokenUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    thinking_tokens: u64,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    total_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct RawCommandBlock {
    #[serde(default)]
    data: RawCommandData,
}

#[derive(Debug, Default, Deserialize)]
struct RawCommandData {
    #[serde(default)]
    groups: Vec<RawGroup>,
}

#[derive(Debug, Deserialize)]
struct RawGroup {
    name: String,
    #[serde(default)]
    buckets: Vec<RawBucket>,
}

#[derive(Debug, Deserialize)]
struct RawBucket {
    id: String,
    name: String,
    window: String,
    remaining_fraction: f64,
    #[serde(default)]
    reset_time: Option<String>,
}

/// Normalize `"1970-01-01T00:00:00Z"` or epoch `<= 0` reset timestamps to `None`.
fn normalize_reset_time(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&trimmed) {
        if dt.timestamp() <= 0 {
            return None;
        }
        return Some(trimmed);
    }
    Some(trimmed)
}

/// Parse and validate `agy usage --json` output into normalized `QuotaBucket`s.
pub fn parse_agy_usage_json(raw: &str) -> Result<AgyUsageReport, QuotaError> {
    let parsed: RawUsagePayload = serde_json::from_str(raw)?;
    if !parsed.status.eq_ignore_ascii_case("SUCCESS") {
        return Err(QuotaError::UnexpectedStatus(parsed.status));
    }

    let mut buckets = Vec::new();
    for group in parsed.command.data.groups {
        for raw_bucket in group.buckets {
            let bucket = QuotaBucket {
                group_name: group.name.clone(),
                bucket_id: raw_bucket.id,
                bucket_name: raw_bucket.name,
                window_label: raw_bucket.window,
                remaining_fraction: raw_bucket.remaining_fraction,
                reset_time: normalize_reset_time(raw_bucket.reset_time),
            };
            bucket.validate()?;
            buckets.push(bucket);
        }
    }

    Ok(AgyUsageReport {
        status: parsed.status,
        usage: AgyTokenUsage {
            input_tokens: parsed.usage.input_tokens,
            output_tokens: parsed.usage.output_tokens,
            thinking_tokens: parsed.usage.thinking_tokens,
            cache_read_tokens: parsed.usage.cache_read_tokens,
            total_tokens: parsed.usage.total_tokens,
        },
        buckets,
    })
}

/// Classify capsule state from the tightest quota bucket against `soft_limit_fraction`.
pub fn classify_quota_state(report: &AgyUsageReport, soft_limit_fraction: f64) -> AccountState {
    let min_fraction = report
        .buckets
        .iter()
        .map(|b| b.remaining_fraction)
        .reduce(f64::min);

    match min_fraction {
        None => AccountState::Active,
        Some(f) if f <= 0.0 => AccountState::ParkedCooldown,
        Some(f) if f <= soft_limit_fraction => AccountState::SoftLimited,
        Some(_) => AccountState::Active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_agy_usage_schema_with_integer_and_epoch_zero_reset() {
        let sample = r#"{
            "conversation_id": "conv-1",
            "status": "SUCCESS",
            "response": "",
            "duration_seconds": 1,
            "num_turns": 0,
            "usage": {"input_tokens": 10, "output_tokens": 5, "thinking_tokens": 0, "cache_read_tokens": 0, "total_tokens": 15},
            "command": {
                "name": "usage",
                "data": {
                    "description": "Quota",
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "buckets": [
                                {"id": "gemini-weekly", "name": "Weekly Limit Remaining", "window": "weekly", "remaining_fraction": 0.4759, "reset_time": "2026-12-08T06:08:26Z"}
                            ]
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {"id": "3p-5h", "name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 1, "reset_time": "1970-01-01T00:00:00Z"}
                            ]
                        }
                    ]
                }
            }
        }"#;

        let report = parse_agy_usage_json(sample).unwrap();
        assert_eq!(report.buckets.len(), 2);
        assert_eq!(
            report.buckets[0].reset_time.as_deref(),
            Some("2026-12-08T06:08:26Z")
        );
        assert_eq!(report.buckets[1].remaining_fraction, 1.0);
        assert_eq!(report.buckets[1].reset_time, None);
        assert_eq!(classify_quota_state(&report, 0.10), AccountState::Active);
    }

    #[test]
    fn classifies_soft_limited_and_zero_and_rejects_bad_fractions() {
        let soft = r#"{"status":"SUCCESS","command":{"data":{"groups":[{"name":"G","buckets":[{"id":"b1","name":"B","window":"5h","remaining_fraction":0.08,"reset_time":"2026-12-03T12:00:00Z"}]}]}}}"#;
        let rep = parse_agy_usage_json(soft).unwrap();
        assert_eq!(classify_quota_state(&rep, 0.10), AccountState::SoftLimited);

        let zero = r#"{"status":"SUCCESS","command":{"data":{"groups":[{"name":"G","buckets":[{"id":"b1","name":"B","window":"5h","remaining_fraction":0,"reset_time":"2026-12-03T12:00:00Z"}]}]}}}"#;
        let rep0 = parse_agy_usage_json(zero).unwrap();
        assert_eq!(
            classify_quota_state(&rep0, 0.10),
            AccountState::ParkedCooldown
        );

        let invalid = r#"{"status":"SUCCESS","command":{"data":{"groups":[{"name":"G","buckets":[{"id":"b1","name":"B","window":"5h","remaining_fraction":1.5}]}]}}}"#;
        assert!(parse_agy_usage_json(invalid).is_err());
    }
}
