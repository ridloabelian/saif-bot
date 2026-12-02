use chrono::DateTime;
use saif_bot_core::{AccountState, FallbackChainPolicy, LoginProfileRecord};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Runtime failure signal driving the account fallback state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FailureSignal {
    RateLimit429 { retry_after_secs: Option<u64> },
    CapacityExhausted,
    QuotaZero { reset_time: Option<String> },
    AuthExpired401,
    TransientError,
}

/// Output state transition emitted by `FallbackFsm::on_failure`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionResult {
    pub next_state: AccountState,
    pub cooldown_until: Option<i64>,
    pub reason: String,
}

/// Candidate profile with optional latest minimum quota fraction for deterministic ranking.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateProfile {
    pub record: LoginProfileRecord,
    pub min_quota_fraction: Option<f64>,
}

/// Deterministic account & multi-harness fallback state machine.
pub struct FallbackFsm;

impl FallbackFsm {
    /// Compute next profile state & cooldown deadline from a failure signal.
    pub fn on_failure(
        signal: &FailureSignal,
        attempt: u32,
        now_epoch: i64,
        policy: &FallbackChainPolicy,
    ) -> TransitionResult {
        match signal {
            FailureSignal::AuthExpired401 => TransitionResult {
                next_state: AccountState::AuthExpired,
                cooldown_until: None,
                reason: "oauth_or_api_auth_expired".to_string(),
            },
            FailureSignal::TransientError => TransitionResult {
                next_state: AccountState::Active,
                cooldown_until: None,
                reason: "transient_error_kept_active".to_string(),
            },
            FailureSignal::QuotaZero { reset_time } => {
                let until = reset_time
                    .as_deref()
                    .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                    .map(|dt| dt.timestamp())
                    .filter(|&ts| ts > now_epoch)
                    .unwrap_or_else(|| now_epoch.saturating_add(bounded_backoff(attempt, policy)));
                TransitionResult {
                    next_state: AccountState::ParkedCooldown,
                    cooldown_until: Some(until),
                    reason: "quota_exhausted".to_string(),
                }
            }
            FailureSignal::RateLimit429 { retry_after_secs } => {
                let delta = retry_after_secs
                    .map(|s| {
                        let min_s = policy.min_cooldown_secs.min(policy.max_cooldown_secs);
                        let max_s = policy.max_cooldown_secs.max(min_s);
                        i64::try_from(s.clamp(min_s, max_s)).unwrap_or(1800)
                    })
                    .unwrap_or_else(|| bounded_backoff(attempt, policy));
                TransitionResult {
                    next_state: AccountState::ParkedCooldown,
                    cooldown_until: Some(now_epoch.saturating_add(delta)),
                    reason: "http_429_rate_limited".to_string(),
                }
            }
            FailureSignal::CapacityExhausted => {
                let delta = bounded_backoff(attempt, policy);
                TransitionResult {
                    next_state: AccountState::ParkedCooldown,
                    cooldown_until: Some(now_epoch.saturating_add(delta)),
                    reason: "model_capacity_exhausted".to_string(),
                }
            }
        }
    }

    /// Promote parked profiles whose `cooldown_until <= now_epoch` back to `Active`.
    pub fn recover_cooldowns(profiles: &mut [LoginProfileRecord], now_epoch: i64) -> Vec<String> {
        let mut recovered = Vec::new();
        for p in profiles {
            if p.state == AccountState::ParkedCooldown {
                if let Some(until) = p.cooldown_until {
                    if until <= now_epoch {
                        p.state = AccountState::Active;
                        p.cooldown_until = None;
                        p.last_error = None;
                        p.updated_at = now_epoch;
                        recovered.push(p.profile_id.clone());
                    }
                }
            }
        }
        recovered
    }

    /// Select next healthy candidate according to `FallbackChainPolicy` (`agy -> claude -> codex -> saif_acp`).
    pub fn select_next<'a>(
        candidates: &'a [CandidateProfile],
        exclude_profile_id: Option<&str>,
        policy: &FallbackChainPolicy,
        now_epoch: i64,
    ) -> Option<&'a CandidateProfile> {
        let mut eligible: Vec<&CandidateProfile> = candidates
            .iter()
            .filter(|c| {
                if Some(c.record.profile_id.as_str()) == exclude_profile_id {
                    return false;
                }
                if !c.record.state.is_routable() {
                    return false;
                }
                if c.record.active_leases >= c.record.max_concurrent {
                    return false;
                }
                if let Some(until) = c.record.cooldown_until {
                    if until > now_epoch {
                        return false;
                    }
                }
                true
            })
            .collect();

        eligible.sort_by(|a, b| compare_candidates(a, b, policy));
        eligible.into_iter().next()
    }
}

fn bounded_backoff(attempt: u32, policy: &FallbackChainPolicy) -> i64 {
    let shift = attempt.min(10);
    let raw = policy.min_cooldown_secs.saturating_mul(1u64 << shift);
    let clamped = raw.clamp(
        policy.min_cooldown_secs,
        policy.max_cooldown_secs.max(policy.min_cooldown_secs),
    );
    i64::try_from(clamped).unwrap_or(1800)
}

fn compare_candidates(
    a: &CandidateProfile,
    b: &CandidateProfile,
    policy: &FallbackChainPolicy,
) -> Ordering {
    let rank_a = policy
        .order
        .iter()
        .position(|h| *h == a.record.harness)
        .unwrap_or(usize::MAX);
    let rank_b = policy
        .order
        .iter()
        .position(|h| *h == b.record.harness)
        .unwrap_or(usize::MAX);
    if rank_a != rank_b {
        return rank_a.cmp(&rank_b);
    }

    // Prefer Active over SoftLimited within the same harness tier.
    let state_rank = |s: AccountState| -> u8 {
        match s {
            AccountState::Active => 0,
            AccountState::SoftLimited => 1,
            _ => 2,
        }
    };
    let sa = state_rank(a.record.state);
    let sb = state_rank(b.record.state);
    if sa != sb {
        return sa.cmp(&sb);
    }

    if a.record.priority_rank != b.record.priority_rank {
        return a.record.priority_rank.cmp(&b.record.priority_rank);
    }

    let qa = a.min_quota_fraction.unwrap_or(1.0);
    let qb = b.min_quota_fraction.unwrap_or(1.0);
    if (qb - qa).abs() > f64::EPSILON {
        return qb.partial_cmp(&qa).unwrap_or(Ordering::Equal);
    }

    a.record
        .active_leases
        .cmp(&b.record.active_leases)
        .then_with(|| a.record.profile_id.cmp(&b.record.profile_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use saif_bot_core::HarnessKind;

    fn mk_profile(
        id: &str,
        harness: HarnessKind,
        state: AccountState,
        rank: i32,
    ) -> CandidateProfile {
        CandidateProfile {
            record: LoginProfileRecord {
                profile_id: id.into(),
                harness,
                label: id.into(),
                node_id: "local".into(),
                capsule_dir: format!("/tmp/{id}"),
                priority_rank: rank,
                max_concurrent: 1,
                active_leases: 0,
                state,
                cooldown_until: None,
                last_error: None,
                updated_at: 100,
            },
            min_quota_fraction: Some(0.8),
        }
    }

    #[test]
    fn fallback_chain_prefers_agy_then_claude_then_codex_then_saif_acp() {
        let policy = FallbackChainPolicy::default();
        let now = 1_700_000_000;

        let mut p1 = mk_profile("agy-01", HarnessKind::Agy, AccountState::ParkedCooldown, 1);
        p1.record.cooldown_until = Some(now + 300);
        let p2 = mk_profile("agy-02", HarnessKind::Agy, AccountState::Active, 2);
        let p3 = mk_profile("claude-01", HarnessKind::Claude, AccountState::Active, 1);
        let p4 = mk_profile("saif-01", HarnessKind::SaifAcp, AccountState::Active, 1);

        let pool = vec![p4.clone(), p3.clone(), p2.clone(), p1.clone()];
        let picked = FallbackFsm::select_next(&pool, Some("agy-01"), &policy, now).unwrap();
        assert_eq!(picked.record.profile_id, "agy-02");

        let pool2 = [p4.clone(), p3.clone(), p1.clone()];
        let picked2 = FallbackFsm::select_next(&pool2, Some("agy-02"), &policy, now).unwrap();
        assert_eq!(picked2.record.profile_id, "claude-01");

        let mut records = vec![p1.record];
        let recovered = FallbackFsm::recover_cooldowns(&mut records, now + 301);
        assert_eq!(recovered, vec!["agy-01"]);
        assert_eq!(records[0].state, AccountState::Active);
        assert_eq!(records[0].cooldown_until, None);
    }

    #[test]
    fn exponential_backoff_clamps_within_policy_bounds() {
        let policy = FallbackChainPolicy::default();
        let t0 = FallbackFsm::on_failure(
            &FailureSignal::RateLimit429 {
                retry_after_secs: None,
            },
            0,
            1000,
            &policy,
        );
        assert_eq!(t0.cooldown_until, Some(1120));
        let t10 = FallbackFsm::on_failure(&FailureSignal::CapacityExhausted, 8, 1000, &policy);
        assert_eq!(t10.cooldown_until, Some(2800));
        let t_auth = FallbackFsm::on_failure(&FailureSignal::AuthExpired401, 0, 1000, &policy);
        assert_eq!(t_auth.next_state, AccountState::AuthExpired);
        assert_eq!(t_auth.cooldown_until, None);
    }
}
