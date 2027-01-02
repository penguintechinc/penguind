//! Zero-leak secret framing between Windows Credential Manager and WSL.
//!
//! Secrets are encoded as a single newline-terminated JSON object piped over
//! `wsl.exe` stdin (`--secrets-stdin-line`), keeping tokens out of `argv`,
//! Windows Event ID 4688 logs, `/proc/*/cmdline`, and `/mnt/c` files.

use crate::crypto::SecretValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema version for the stdin secrets envelope.
pub const SECRETS_ENVELOPE_VERSION: u32 = 1;

/// Wire envelope sent as a single JSON line on `wsl.exe` stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretsEnvelope {
    version: u32,
    secrets: BTreeMap<String, String>,
}

/// Returns the environment variable names fetched for a given agent.
pub fn agent_secret_keys(agent: Option<&str>) -> &'static [&'static str] {
    match agent.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("claude") => &[
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        Some("codex") => &[
            "OPENAI_API_KEY",
            "CODEX_API_KEY",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        Some("agy") | Some("antigravity") => &[
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "ANTIGRAVITY_API_KEY",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        Some("opencode") => &[
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        Some("hermes") | Some("hermes-agent") => &[
            "OPENROUTER_API_KEY",
            "NOUS_API_KEY",
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        Some(other) if !other.trim().is_empty() => &[
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "OPENROUTER_API_KEY",
            "FIRECRAWL_API_KEY",
            "GH_TOKEN",
        ],
        _ => &["GH_TOKEN"],
    }
}

/// Returns `true` when `key` is a valid POSIX/Windows uppercase env var name.
pub fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Encodes `secrets` as a single-line JSON frame ending with `\n`.
pub fn encode_secrets_stdin(secrets: &BTreeMap<String, SecretValue>) -> Result<String, String> {
    let mut plain = BTreeMap::new();
    for (k, v) in secrets {
        if !is_valid_env_key(k) {
            return Err(format!("invalid secret environment variable name: {k}"));
        }
        let raw = v.expose();
        if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
            return Err(format!(
                "secret value for {k} contains forbidden control character"
            ));
        }
        plain.insert(k.clone(), raw.to_string());
    }
    let env = SecretsEnvelope {
        version: SECRETS_ENVELOPE_VERSION,
        secrets: plain,
    };
    let mut json = serde_json::to_string(&env)
        .map_err(|e| format!("failed to serialize secrets envelope: {e}"))?;
    json.push('\n');
    Ok(json)
}

/// Decodes and validates a single JSON line produced by [`encode_secrets_stdin`].
pub fn decode_secrets_stdin(line: &str) -> Result<BTreeMap<String, SecretValue>, String> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let env: SecretsEnvelope = serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid secrets stdin envelope: {e}"))?;
    if env.version != SECRETS_ENVELOPE_VERSION {
        return Err(format!(
            "unsupported secrets envelope version: {}",
            env.version
        ));
    }
    let mut out = BTreeMap::new();
    for (k, v) in env.secrets {
        if !is_valid_env_key(&k) {
            return Err(format!("invalid secret environment variable name: {k}"));
        }
        if v.contains('\0') || v.contains('\n') || v.contains('\r') {
            return Err(format!(
                "secret value for {k} contains forbidden control character"
            ));
        }
        out.insert(k, SecretValue::new(v));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_valid_secrets_and_rejects_bad_keys_or_newlines() {
        assert!(agent_secret_keys(Some("claude")).contains(&"ANTHROPIC_API_KEY"));
        assert!(agent_secret_keys(Some("agy")).contains(&"GEMINI_API_KEY"));
        assert!(agent_secret_keys(Some("hermes")).contains(&"OPENROUTER_API_KEY"));
        assert!(agent_secret_keys(Some("hermes-agent")).contains(&"NOUS_API_KEY"));
        assert!(agent_secret_keys(None).contains(&"GH_TOKEN"));

        let mut map = BTreeMap::new();
        map.insert(
            "ANTHROPIC_API_KEY".to_string(),
            SecretValue::new("sk-ant-123"),
        );
        map.insert("GH_TOKEN".to_string(), SecretValue::new("ghp_xyz"));
        let frame = encode_secrets_stdin(&map).expect("encode");
        assert!(frame.ends_with('\n'));
        assert_eq!(frame.lines().count(), 1);

        let decoded = decode_secrets_stdin(&frame).expect("decode");
        assert_eq!(decoded["ANTHROPIC_API_KEY"].expose(), "sk-ant-123");
        assert_eq!(decoded["GH_TOKEN"].expose(), "ghp_xyz");

        let mut bad_key = BTreeMap::new();
        bad_key.insert("bad-key".to_string(), SecretValue::new("x"));
        assert!(encode_secrets_stdin(&bad_key).is_err());

        let mut bad_val = BTreeMap::new();
        bad_val.insert("GOOD_KEY".to_string(), SecretValue::new("line1\nline2"));
        assert!(encode_secrets_stdin(&bad_val).is_err());
        assert!(decode_secrets_stdin(r#"{"version":99,"secrets":{}}"#).is_err());
    }
}
