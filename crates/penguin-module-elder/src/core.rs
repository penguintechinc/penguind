//! Target-neutral Elder module logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! Every Elder command needs either the session JWT (secret store, which the
//! guest cannot read) or the loopback OIDC listener, and the `http_request`
//! host tool attaches a *module-declared credential*, not a user session. So
//! every command is native-only: on wasm each fails loudly with
//! [`CoreError::Unsupported`], never a silent stub. The typed config
//! allowlist and the pure flag helpers the native handlers share also live
//! here.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Elder's production origin; mirrored by `elder_client::DEFAULT_BASE_URL`
/// (asserted equal in the native tests).
pub const DEFAULT_BASE_URL: &str = "https://elderrms.app";

/// Default per-request HTTP timeout, seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Default time the loopback listener waits for the IdP redirect, seconds.
pub const DEFAULT_LOGIN_TIMEOUT_SECS: u64 = 300;

/// Command ids for the Elder module.
pub const NATIVE_ONLY_COMMANDS: &[&str] = &["status", "login", "whoami", "issues", "issue"];

/// Replaces any `user[:password]@` userinfo in a URL with `****`, so a
/// credential embedded in a configured URL never reaches output or logs.
/// A URL without userinfo is returned unchanged.
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://").map(|i| i + 3) else {
        return url.to_string();
    };
    let rest = &url[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{}****@{}", &url[..scheme_end], &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// The module's own on-disk config (`modules.d/elder.yaml`, surfaced by the
/// daemon as `elder.*`). A typed allowlist: `deny_unknown_fields` means any
/// other key (`client_secret`, `token`, ...) is rejected at parse time, so a
/// credential can never be smuggled into config or echoed from it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleConfig {
    /// Elder origin (`elder.base_url`), e.g. `https://elderrms.app`.
    pub base_url: String,
    /// Per-request HTTP timeout in seconds (1..=300).
    pub timeout_secs: u64,
    /// Default OIDC IdP configuration id for `login` (`--idp-id` overrides).
    pub idp_id: Option<i64>,
    /// Fixed loopback port for the OIDC redirect (0 = pick a free one); set
    /// it when the IdP only allows pre-registered redirect URIs.
    pub login_port: u16,
    /// Seconds the loopback listener waits for the IdP redirect (5..=900).
    pub login_timeout_secs: u64,
}

impl Default for ModuleConfig {
    /// The production origin with default timeouts and no IdP preset.
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            idp_id: None,
            login_port: 0,
            login_timeout_secs: DEFAULT_LOGIN_TIMEOUT_SECS,
        }
    }
}

/// The only config fields ever shown to a user (status output): the same
/// allowlist as [`ModuleConfig`], with the base URL's userinfo redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigView {
    /// Elder origin with any `user:pass@` redacted.
    pub base_url: String,
    /// Per-request timeout, seconds.
    pub timeout_secs: u64,
    /// Default OIDC IdP id, when set.
    pub idp_id: Option<i64>,
    /// Fixed loopback port (0 = ephemeral).
    pub login_port: u16,
    /// Login redirect wait, seconds.
    pub login_timeout_secs: u64,
}

impl ModuleConfig {
    /// Builds the redacted, allowlisted view of this config.
    pub fn view(&self) -> ConfigView {
        ConfigView {
            base_url: redact_url(&self.base_url),
            timeout_secs: self.timeout_secs,
            idp_id: self.idp_id,
            login_port: self.login_port,
            login_timeout_secs: self.login_timeout_secs,
        }
    }
}

/// Parses an optional boolean flag, returning `None` when absent or unparsable.
/// Lets handlers distinguish unset from explicitly false.
pub fn flag_bool(flags: &HashMap<String, String>, name: &str) -> Option<bool> {
    flags.get(name).and_then(|v| match v.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    })
}

/// Returns a flag's value only when it is present and non-empty (trimmed).
/// Treats an empty string the same as an omitted flag.
pub fn flag_non_empty(flags: &HashMap<String, String>, name: &str) -> Option<String> {
    flags
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reports whether the caller asked for JSON output via `--json`.
/// Selects between structured and human-readable rendering.
pub fn wants_json(flags: &HashMap<String, String>) -> bool {
    flag_bool(flags, "json").unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command ids are unique.
    #[test]
    fn tables_are_disjoint_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for id in NATIVE_ONLY_COMMANDS {
            assert!(seen.insert(*id), "duplicate {id}");
        }
    }

    /// Flag helpers: tri-state bool, trimmed non-empty, `--json`.
    #[test]
    fn flag_helpers() {
        let f: HashMap<String, String> =
            [("a", "yes"), ("b", "maybe"), ("c", "  "), ("json", "true")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(flag_bool(&f, "a"), Some(true));
        assert_eq!(flag_bool(&f, "b"), None);
        assert_eq!(flag_non_empty(&f, "c"), None);
        assert_eq!(flag_non_empty(&f, "a").as_deref(), Some("yes"));
        assert!(wants_json(&f));
    }

    /// URL userinfo is redacted; plain URLs and non-URLs pass through.
    #[test]
    fn redact_url_hides_userinfo() {
        assert_eq!(
            redact_url("https://u:p4ss@elder.example/x"),
            "https://****@elder.example/x"
        );
        assert_eq!(redact_url("https://elderrms.app"), "https://elderrms.app");
        assert_eq!(redact_url("not a url"), "not a url");
    }

    /// The config is a typed allowlist: credential-looking keys are rejected
    /// at parse time and the error never echoes the secret value.
    #[test]
    fn config_rejects_secret_looking_keys_without_echoing_values() {
        for key in [
            "client_secret",
            "token",
            "access_token",
            "refresh_token",
            "password",
            "elder_token",
        ] {
            let doc = serde_json::json!({ key: "s3cr3t-value" });
            let err = serde_json::from_value::<ModuleConfig>(doc).expect_err(key);
            assert!(!err.to_string().contains("s3cr3t-value"), "{key}: {err}");
        }
        let ok: ModuleConfig =
            serde_json::from_value(serde_json::json!({"base_url": "https://x", "idp_id": 4}))
                .expect("known keys parse");
        assert_eq!(
            (ok.idp_id, ok.timeout_secs),
            (Some(4), DEFAULT_TIMEOUT_SECS)
        );
    }

    /// The view redacts the base URL's userinfo and carries only allowlisted keys.
    #[test]
    fn view_is_redacted_and_allowlisted() {
        let cfg = ModuleConfig {
            base_url: "https://u:topsecret@elder.example".into(),
            ..ModuleConfig::default()
        };
        let json = serde_json::to_value(cfg.view()).expect("ser");
        assert!(!json.to_string().contains("topsecret"));
        let mut keys: Vec<&str> = json
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "base_url",
                "idp_id",
                "login_port",
                "login_timeout_secs",
                "timeout_secs"
            ]
        );
    }
}
