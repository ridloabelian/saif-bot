use regex::{Captures, Regex};
use std::sync::OnceLock;

fn bearer_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(authorization\s*:\s*bearer\s+|\bbearer\s+)([A-Za-z0-9._~+/=-]{12,})")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn connstr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b((?:postgres|postgresql|mysql|redis|rediss|mongodb|mongodb\+srv|amqp|amqps)://[^/\s:@]*:)([^@\s/]+)(@)",
        )
        .unwrap_or_else(|_| unreachable!())
    })
}

fn api_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{16,}|fr_(?:live|test)_[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|GOCSPX-[A-Za-z0-9_-]{10,}|ya29\.[A-Za-z0-9._-]{10,}|1//0[A-Za-z0-9_-]{10,}|\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b|\b\d{8,12}:AA[A-Za-z0-9_-]{30,}\b)",
        )
        .unwrap_or_else(|_| unreachable!())
    })
}

fn ani_env_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)\b(ANI_SEK_KEY|ANI_SEK_PREVIOUS_KEY|ANI_PAYMENKU_API_KEY|ANI_PAYMENKU_SECRET|ANI_WA_TOKEN)(\s*(?:=|:)\s*)("[^"\n]*"|'[^'\n]*'|[^\s"'`,;)\]]+)"#,
        )
        .unwrap_or_else(|_| unreachable!())
    })
}

fn cli_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)(^|[\s=(,\[])(--access-token|--auth-token|--api-key|--password|--secret|--token|--pass|-k)(=|[ \t]+)("[^"\n]*"|'[^'\n]*'|[^\s"'`\-,;)\]][^\s"'`,;)\]]*)"#,
        )
        .unwrap_or_else(|_| unreachable!())
    })
}

/// Mask Bearer headers, database URI passwords, API/OAuth/bot tokens, and CLI credential flags.
pub fn redact_sensitive_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let step1 = bearer_re().replace_all(input, "${1}[REDACTED_SECRET]");
    let step2 = connstr_re().replace_all(&step1, "${1}[REDACTED_DB_SECRET]${3}");
    let step3 = api_key_re().replace_all(&step2, "[REDACTED_API_KEY]");
    let step4 = ani_env_re().replace_all(&step3, |caps: &Captures| {
        let value = &caps[3];
        if value.starts_with("[REDACTED")
            || value
                .trim_matches('"')
                .trim_matches('\'')
                .starts_with("[REDACTED")
        {
            return caps[0].to_string();
        }
        format!("{}{}[REDACTED_SECRET]", &caps[1], &caps[2])
    });
    cli_flag_re()
        .replace_all(&step4, |caps: &Captures| {
            let value = &caps[4];
            if value.starts_with("[REDACTED") {
                return caps[0].to_string();
            }
            format!("{}{}{}[REDACTED_SECRET]", &caps[1], &caps[2], &caps[3])
        })
        .into_owned()
}

/// Fail-closed pathspec filter for `Move Thread` patch bundles: blocks secrets, keys, `.env*`,
/// vendor/build caches, VCS metadata, and path traversal (`..`).
pub fn is_forbidden_migration_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    let trimmed = normalized.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return true;
    }

    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return true;
    }

    for seg in &segments {
        let lower = seg.to_ascii_lowercase();
        if *seg == ".."
            || lower == ".git"
            || lower == "target"
            || lower == "node_modules"
            || lower == ".env"
            || lower.starts_with(".env.")
        {
            return true;
        }
    }

    let file_lower = segments.last().unwrap_or(&"").to_ascii_lowercase();
    file_lower == "antigravity-oauth-token"
        || file_lower == "mcp_oauth_tokens.json"
        || file_lower.ends_with(".pem")
        || file_lower.ends_with(".key")
        || file_lower.starts_with("id_rsa")
        || file_lower.starts_with("id_ed25519")
        || file_lower.contains("credentials")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_tokens_uris_and_cli_flags_without_corrupting_prose() {
        assert_eq!(
            redact_sensitive_text("Authorization: Bearer super-secret-token-123456"),
            "Authorization: Bearer [REDACTED_SECRET]"
        );
        assert_eq!(
            redact_sensitive_text("postgres://ridlo:p4ssw0rd@db.internal:5432/saif"),
            "postgres://ridlo:[REDACTED_DB_SECRET]@db.internal:5432/saif"
        );
        assert_eq!(
            redact_sensitive_text("key=sk-ant-api03-abcdef123456"),
            "key=[REDACTED_API_KEY]"
        );
        assert_eq!(
            redact_sensitive_text("oauth ya29.a0ARrdaM-exampletoken123"),
            "oauth [REDACTED_API_KEY]"
        );
        assert_eq!(
            redact_sensitive_text("cli --token s3cr3tVal --verbose"),
            "cli --token [REDACTED_SECRET] --verbose"
        );
        let prose = "non-token prose and json {\"--token\": \"key_name_only\"}";
        assert_eq!(redact_sensitive_text(prose), prose);
    }

    #[test]
    fn masks_flareroute_google_oauth_and_ani_secrets() {
        let raw = concat!(
            "fr_live_routerSecret987654 and fr_test_stagingKey123456; ",
            "GOCSPX-TestGoogleSecret123 ya29.a0ShortTok12 1//0gRefreshTokenAbc123; ",
            "ANI_SEK_KEY=OldSekKey999 ANI_SEK_PREVIOUS_KEY=\"PrevSek888\" ",
            "ANI_PAYMENKU_API_KEY=pm_live_001 ANI_PAYMENKU_SECRET='whsec_ani_9' ANI_WA_TOKEN=wa_tok_77"
        );
        let cleaned = redact_sensitive_text(raw);
        for leaked in [
            "fr_live_routerSecret987654",
            "fr_test_stagingKey123456",
            "GOCSPX-TestGoogleSecret123",
            "ya29.a0ShortTok12",
            "1//0gRefreshTokenAbc123",
            "OldSekKey999",
            "PrevSek888",
            "pm_live_001",
            "whsec_ani_9",
            "wa_tok_77",
        ] {
            assert!(
                !cleaned.contains(leaked),
                "leaked secret {leaked} in: {cleaned}"
            );
        }
        assert!(cleaned.contains("ANI_SEK_KEY=[REDACTED_SECRET]"));
        assert!(cleaned.contains("ANI_SEK_PREVIOUS_KEY=[REDACTED_SECRET]"));
        assert!(cleaned.contains("ANI_PAYMENKU_API_KEY=[REDACTED_SECRET]"));
        assert!(cleaned.contains("ANI_PAYMENKU_SECRET=[REDACTED_SECRET]"));
        assert!(cleaned.contains("ANI_WA_TOKEN=[REDACTED_SECRET]"));

        // Prose referencing ANI key names without assignment stays readable.
        let note = "Rotate ANI_SEK_KEY and ANI_WA_TOKEN via vault checklist.";
        assert_eq!(redact_sensitive_text(note), note);
    }

    #[test]
    fn blocks_sensitive_or_bloat_migration_paths() {
        for bad in [
            ".env",
            ".env.local",
            "apps/web/.env.production",
            "certs/server.pem",
            "keys/priv.key",
            ".ssh/id_rsa",
            ".ssh/id_ed25519.pub",
            "config/.credentials.json",
            "antigravity-oauth-token",
            "mcp_oauth_tokens.json",
            "target/debug/saif-bot",
            "web/node_modules/pkg/index.js",
            ".git/config",
            "../outside.txt",
        ] {
            assert!(
                is_forbidden_migration_path(bad),
                "expected forbidden: {bad}"
            );
        }

        for ok in [
            "src/main.rs",
            "crates/saif-bot-core/src/lib.rs",
            "docs/architecture.md",
            "README.md",
        ] {
            assert!(!is_forbidden_migration_path(ok), "expected allowed: {ok}");
        }
    }
}
