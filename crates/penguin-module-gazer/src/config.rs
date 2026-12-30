//! Configuration and JSON Schema validation for `gazer`.
//!
//! Authentication tokens are NEVER stored in config; [`crate::GazerModule::init`]
//! reads them strictly from `HostServices::secrets()` (`"cat"` or `"token"`).

use serde::{Deserialize, Serialize};

/// On-disk YAML configuration for the `gazer` module.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct ModuleConfig {
    /// Waddles hub origin URL (e.g. `https://waddles.app`).
    pub hub_url: String,
    /// Community UUID (or numeric ID) targeted by admin/member calls.
    pub community_id: String,
    /// Optional path to a PEM-encoded CA certificate bundle.
    pub ca_cert_path: Option<String>,
    /// Per-request HTTP timeout in seconds (1..=300).
    pub timeout_secs: u64,
}

impl Default for ModuleConfig {
    /// Returns the default value for this type.
    fn default() -> Self {
        Self {
            hub_url: gazer_client::DEFAULT_HUB_URL.to_string(),
            community_id: String::new(),
            ca_cert_path: None,
            timeout_secs: gazer_client::DEFAULT_TIMEOUT_SECS,
        }
    }
}

/// JSON Schema (draft-07) validated by the daemon before [`crate::GazerModule::init`].
pub const CONFIG_SCHEMA: &str = r#"{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "hub_url": {
      "type": "string",
      "description": "Waddles hub origin URL",
      "default": "https://waddles.app"
    },
    "community_id": {
      "type": "string",
      "description": "Target community UUID or ID",
      "default": ""
    },
    "ca_cert_path": {
      "type": ["string", "null"],
      "description": "Optional path to PEM CA certificate bundle",
      "default": null
    },
    "timeout_secs": {
      "type": "integer",
      "description": "HTTP request timeout in seconds",
      "minimum": 1,
      "maximum": 300,
      "default": 30
    }
  }
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(CONFIG_SCHEMA).expect("valid schema JSON");
        jsonschema::validator_for(&schema).expect("compile schema")
    }

    #[test]
    fn schema_accepts_default_config() {
        let v = validator();
        let val = serde_json::to_value(ModuleConfig::default()).expect("serialize default");
        assert!(v.is_valid(&val));
    }

    #[test]
    fn schema_accepts_empty_object_and_full_config() {
        let v = validator();
        assert!(v.is_valid(&serde_json::json!({})));
        assert!(v.is_valid(&serde_json::json!({
            "hub_url": "https://hub.example.com",
            "community_id": "550e8400-e29b-41d4-a716-446655440000",
            "ca_cert_path": "/etc/ssl/certs/custom.pem",
            "timeout_secs": 15
        })));
    }

    #[test]
    fn schema_rejects_unknown_properties_or_bad_timeout() {
        let v = validator();
        assert!(!v.is_valid(&serde_json::json!({ "token": "never-in-config" })));
        assert!(!v.is_valid(&serde_json::json!({ "timeout_secs": 0 })));
        assert!(!v.is_valid(&serde_json::json!({ "timeout_secs": 999 })));
    }
}
