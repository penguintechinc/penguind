//! Configuration and JSON Schema for `penguin-ai-sandbox`.
//!
//! Configuration is validated by `penguind` against [`CONFIG_SCHEMA`] before
//! being passed into [`penguin_sdk::Module::init`].

use serde::{Deserialize, Serialize};

use crate::error::AiSandboxError;
use crate::plugins::McpIsolationMode;
use crate::policy::{LocalPolicyInput, validate_etag_hex};
use crate::store::DEFAULT_AUDIT_QUEUE_MAX_BYTES;

/// Default bounded on-disk audit queue capacity (events).
pub const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 10_000;

/// Operating mode for the AI sandbox module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// Managed when penguind supplies a policy; otherwise unmanaged local mode.
    #[default]
    Auto,
    /// Require a policy from penguind; refuse sandboxes without one.
    Managed,
    /// Local-only mode using local policy/overlay files. Refused on a machine
    /// that is already managed.
    Unmanaged,
}

/// Module configuration parsed from YAML/JSON provided via `HostServices::config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleConfig {
    /// Operating mode (`auto`, `managed`, or `unmanaged`).
    pub mode: SandboxMode,
    /// Optional path to a local policy file used in unmanaged mode.
    pub local_policy_path: Option<String>,
    /// Optional list of local overlay YAML/JSON file paths.
    pub local_overlays: Vec<String>,
    /// Maximum number of queued audit events persisted on disk.
    pub audit_queue_capacity: usize,
    /// Maximum bytes of queued audit events persisted on disk.
    pub audit_queue_max_bytes: usize,
    /// Unix socket (mode 0660) for system <-> user component IPC. Unset: a
    /// `penguin-ai-sandbox` directory, outside the data directory, under
    /// `RUNTIME_DIRECTORY`, `XDG_RUNTIME_DIR` (unprivileged service with
    /// `allowed_uids` empty) or `/run` (`/var/run` on macOS).
    ///
    /// For another user to connect, all three settings must agree: the path
    /// must be traversable by that user, `socket_gid` a group the user belongs
    /// to, and `allowed_uids` must list the user.
    pub user_socket_path: Option<String>,
    /// UIDs allowed to connect to the socket. Empty means only the UID this
    /// module runs as; root is not implied. See `user_socket_path`.
    #[serde(default)]
    pub allowed_uids: Vec<u32>,
    /// Group given to the socket. See `user_socket_path`.
    #[serde(default)]
    pub socket_gid: Option<u32>,
    /// Directory holding the runtime releases and `g<agent>` wrappers
    /// (defaults to `<data_dir>/bin`). Neither it nor anything checked inside
    /// may be writable by another user.
    pub runtime_bin_dir: Option<String>,
    /// Optional directory containing pre-staged `gvisor.tar.bz2` (Linux) or
    /// `sentrydarwin.tar.gz` (macOS 26+ `arm64`), still SHA-256-verified before
    /// extraction.
    pub runtime_asset_dir: Option<String>,
    /// Optional 64-char lowercase hex SHA-256 digest pinning the macOS 26+
    /// `arm64` `sentrydarwin.tar.gz` archive (see
    /// `.github/workflows/build-sentrydarwin.yml`). Both this and
    /// `macos_runtime_url` must be set to enable macOS runtime installs.
    pub macos_runtime_sha256: Option<String>,
    /// Optional HTTPS download URL for the pinned macOS 26+ `arm64`
    /// `sentrydarwin.tar.gz` archive.
    pub macos_runtime_url: Option<String>,
    /// Automatically install pinned `runsc` on `start()` if missing.
    pub auto_install_runtime: bool,
    /// Enable the cross-platform plugin marketplace and dynamic harnesses.
    pub plugins_enabled: bool,
    /// Optional allowlist of permitted plugin names (`None` = any).
    pub allowed_plugins: Option<Vec<String>>,
    /// Harnesses the operator disabled.
    pub disabled_harnesses: Vec<String>,
    /// Default OS-native isolation mode for host MCP servers (`host` or `os`).
    pub mcp_isolation_mode: McpIsolationMode,
    /// Inline sandbox policy, from `penguind` via `HostServices::config()`.
    /// The hub client does not pass hub policy settings there yet.
    pub policy: Option<LocalPolicyInput>,
    /// Version tag of the managed policy above (64 hex characters), shown in
    /// `status` as the applied policy version.
    pub policy_etag: Option<String>,
}

impl Default for ModuleConfig {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Auto,
            local_policy_path: None,
            local_overlays: Vec::new(),
            audit_queue_capacity: DEFAULT_AUDIT_QUEUE_CAPACITY,
            audit_queue_max_bytes: DEFAULT_AUDIT_QUEUE_MAX_BYTES,
            user_socket_path: None,
            allowed_uids: Vec::new(),
            socket_gid: None,
            runtime_bin_dir: None,
            runtime_asset_dir: None,
            macos_runtime_sha256: None,
            macos_runtime_url: None,
            auto_install_runtime: true,
            plugins_enabled: true,
            allowed_plugins: None,
            disabled_harnesses: Vec::new(),
            mcp_isolation_mode: McpIsolationMode::Host,
            policy: None,
            policy_etag: None,
        }
    }
}

impl ModuleConfig {
    /// Parses configuration bytes (empty bytes yield [`ModuleConfig::default`]).
    pub fn from_bytes(raw: &[u8]) -> Result<Self, AiSandboxError> {
        if raw.is_empty() {
            return Ok(Self::default());
        }
        let cfg: Self = serde_norway::from_slice(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates numeric bounds on the parsed configuration.
    pub fn validate(&self) -> Result<(), AiSandboxError> {
        if self.audit_queue_capacity == 0 {
            return Err(AiSandboxError::Config(
                "audit_queue_capacity must be at least 1".to_string(),
            ));
        }
        if self.audit_queue_max_bytes == 0 {
            return Err(AiSandboxError::Config(
                "audit_queue_max_bytes must be at least 1".to_string(),
            ));
        }
        if let Some(etag) = &self.policy_etag
            && !validate_etag_hex(etag)
        {
            return Err(AiSandboxError::Config(
                "policy_etag must be 64 lowercase hex characters".to_string(),
            ));
        }
        if let Some(sha) = &self.macos_runtime_sha256
            && !validate_etag_hex(sha)
        {
            return Err(AiSandboxError::Config(
                "macos_runtime_sha256 must be 64 lowercase hex characters".to_string(),
            ));
        }
        if let Some(url) = &self.macos_runtime_url
            && !url.starts_with("https://")
        {
            return Err(AiSandboxError::Config(
                "macos_runtime_url must start with https://".to_string(),
            ));
        }
        if let Some(policy) = &self.policy
            && policy.version != Some(1)
        {
            return Err(AiSandboxError::Config(
                "managed policy must declare version: 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// JSON Schema (draft 2020-12) for [`ModuleConfig`].
pub const CONFIG_SCHEMA: &[u8] = br#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "mode": {
      "type": "string",
      "enum": ["auto", "managed", "unmanaged"],
      "default": "auto"
    },
    "local_policy_path": {
      "type": ["string", "null"]
    },
    "local_overlays": {
      "type": "array",
      "items": { "type": "string" },
      "default": []
    },
    "audit_queue_capacity": {
      "type": "integer",
      "minimum": 1,
      "default": 10000
    },
    "audit_queue_max_bytes": {
      "type": "integer",
      "minimum": 1,
      "default": 67108864
    },
    "user_socket_path": {
      "type": ["string", "null"],
      "description": "IPC socket (mode 0660). Unset: a penguin-ai-sandbox directory under RUNTIME_DIRECTORY, XDG_RUNTIME_DIR (unprivileged, allowed_uids empty) or /run. A peer needs to traverse to it, hold write access through socket_gid and be in allowed_uids."
    },
    "allowed_uids": {
      "type": "array",
      "description": "UIDs served. Empty: only the service's own. Another user's UID also needs socket_gid set to a group it belongs to.",
      "items": { "type": "integer", "minimum": 0 },
      "default": []
    },
    "socket_gid": {
      "type": ["integer", "null"],
      "description": "Group given to the socket so that other users listed in allowed_uids can connect.",
      "minimum": 0
    },
    "runtime_bin_dir": {
      "type": ["string", "null"]
    },
    "runtime_asset_dir": {
      "type": ["string", "null"]
    },
    "macos_runtime_sha256": {
      "type": ["string", "null"],
      "pattern": "^[0-9a-f]{64}$",
      "description": "64 lowercase hex SHA-256 digest pinning the macOS 26+ arm64 sentrydarwin.tar.gz archive."
    },
    "macos_runtime_url": {
      "type": ["string", "null"],
      "pattern": "^https://",
      "description": "HTTPS download URL for the pinned macOS 26+ arm64 sentrydarwin.tar.gz archive."
    },
    "auto_install_runtime": {
      "type": "boolean",
      "default": true
    },
    "plugins_enabled": {
      "type": "boolean",
      "default": true
    },
    "allowed_plugins": {
      "type": ["array", "null"],
      "items": { "type": "string" }
    },
    "disabled_harnesses": {
      "type": "array",
      "items": { "type": "string" },
      "default": []
    },
    "mcp_isolation_mode": {
      "type": "string",
      "enum": ["host", "os"],
      "default": "host"
    },
    "policy": {
      "type": ["object", "null"]
    },
    "policy_etag": {
      "type": ["string", "null"]
    }
  }
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_stale_and_reload_keys_are_rejected() {
        // These keys had no effect; they are refused so an operator cannot
        // believe a staleness ceiling or reload interval is in force.
        for key in ["max_stale_s: 60", "hot_reload_interval_s: 5"] {
            assert!(
                serde_norway::from_str::<ModuleConfig>(key).is_err(),
                "{key} should be rejected"
            );
        }
    }

    #[test]
    fn schema_compiles_and_accepts_default_config() {
        let schema_val: serde_json::Value =
            serde_json::from_slice(CONFIG_SCHEMA).expect("valid schema json");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");
        let default_val = serde_json::to_value(ModuleConfig::default()).expect("serialize default");
        assert!(validator.is_valid(&default_val));
    }

    #[test]
    fn empty_bytes_yield_default() {
        let cfg = ModuleConfig::from_bytes(b"").expect("empty config");
        assert_eq!(cfg, ModuleConfig::default());
    }

    #[test]
    fn direct_waddleai_keys_are_rejected() {
        // The module has no WaddleAI URL, credential, or TLS trust settings:
        // policy arrives only from penguind via HostServices::config().
        for key in [
            "server_url: https://ai.example\n",
            "poll_interval_s: 300\n",
            "tls_ca_pem_path: /tmp/ca.pem\n",
        ] {
            assert!(
                ModuleConfig::from_bytes(key.as_bytes()).is_err(),
                "config key must be refused: {key:?}"
            );
        }
    }

    #[test]
    fn schema_rejects_direct_waddleai_keys() {
        let schema_val: serde_json::Value =
            serde_json::from_slice(CONFIG_SCHEMA).expect("valid schema json");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");
        let keys = [
            ("server_url", serde_json::json!("https://ai.example")),
            ("poll_interval_s", serde_json::json!(300)),
            ("tls_ca_pem_path", serde_json::json!("/tmp/ca.pem")),
        ];
        for (key, value) in keys {
            let mut obj = serde_json::Map::new();
            obj.insert(key.to_string(), value);
            assert!(
                !validator.is_valid(&serde_json::Value::Object(obj)),
                "schema must reject {key}"
            );
        }
    }

    #[test]
    fn policy_etag_must_be_64_lowercase_hex() {
        for bad in ["abc", &"AB".repeat(32), &"zz".repeat(32)] {
            let raw = format!("policy_etag: {bad}\n");
            assert!(
                ModuleConfig::from_bytes(raw.as_bytes()).is_err(),
                "etag must be refused: {bad}"
            );
        }
        let ok = format!("policy_etag: {}\n", "ab".repeat(32));
        assert!(ModuleConfig::from_bytes(ok.as_bytes()).is_ok());
    }

    #[test]
    fn managed_policy_must_declare_version_1() {
        let unversioned = "policy:\n  network:\n    endpoints: []\n";
        let err = ModuleConfig::from_bytes(unversioned.as_bytes())
            .expect_err("unversioned managed policy must be refused");
        assert!(err.to_string().contains("version"), "{err}");
        let v2 = "policy:\n  version: 2\n";
        assert!(ModuleConfig::from_bytes(v2.as_bytes()).is_err());
        let v1 = "policy:\n  version: 1\n";
        assert!(ModuleConfig::from_bytes(v1.as_bytes()).is_ok());
    }

    #[test]
    fn macos_runtime_sha256_must_be_64_lowercase_hex() {
        let schema_val: serde_json::Value =
            serde_json::from_slice(CONFIG_SCHEMA).expect("valid schema json");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");

        let valid = "0123456789abcdef".repeat(4);
        let ok_raw = format!("macos_runtime_sha256: {valid}\n");
        let parsed = ModuleConfig::from_bytes(ok_raw.as_bytes()).expect("valid macos sha256");
        assert_eq!(parsed.macos_runtime_sha256.as_deref(), Some(valid.as_str()));
        assert!(validator.is_valid(&serde_json::json!({ "macos_runtime_sha256": valid })));
        assert!(validator.is_valid(&serde_json::json!({ "macos_runtime_sha256": null })));

        let too_short = "a".repeat(63);
        let too_long = "a".repeat(65);
        let uppercase = "AB".repeat(32);
        let non_hex = "zz".repeat(32);
        for bad in [&too_short, &too_long, &uppercase, &non_hex] {
            let raw = format!("macos_runtime_sha256: {bad}\n");
            let err = ModuleConfig::from_bytes(raw.as_bytes())
                .expect_err("invalid macos_runtime_sha256 must be refused");
            assert!(err.to_string().contains("macos_runtime_sha256"), "{err}");
            assert!(
                !validator.is_valid(&serde_json::json!({ "macos_runtime_sha256": bad })),
                "schema must reject macos_runtime_sha256={bad}"
            );
        }
    }

    #[test]
    fn macos_runtime_url_must_start_with_https() {
        let schema_val: serde_json::Value =
            serde_json::from_slice(CONFIG_SCHEMA).expect("valid schema json");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");

        let ok_url = "https://example.invalid/releases/sentrydarwin-darwin-arm64.tar.gz";
        let ok_raw = format!("macos_runtime_url: {ok_url}\n");
        let parsed = ModuleConfig::from_bytes(ok_raw.as_bytes()).expect("valid macos url");
        assert_eq!(parsed.macos_runtime_url.as_deref(), Some(ok_url));
        assert!(validator.is_valid(&serde_json::json!({ "macos_runtime_url": ok_url })));
        assert!(validator.is_valid(&serde_json::json!({ "macos_runtime_url": null })));

        for bad in [
            "http://example.invalid/sentrydarwin.tar.gz",
            "file:///tmp/sentrydarwin.tar.gz",
            "/tmp/sentrydarwin.tar.gz",
            "",
        ] {
            let raw = format!("macos_runtime_url: \"{bad}\"\n");
            let err = ModuleConfig::from_bytes(raw.as_bytes())
                .expect_err("non-https macos_runtime_url must be refused");
            assert!(err.to_string().contains("https://"), "{err}");
            assert!(
                !validator.is_valid(&serde_json::json!({ "macos_runtime_url": bad })),
                "schema must reject macos_runtime_url={bad}"
            );
        }
    }
}
