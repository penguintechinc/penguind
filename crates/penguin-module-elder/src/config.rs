//! JSON Schema for the `elder` module config and its validation.
//!
//! The typed struct itself ([`crate::core::ModuleConfig`]) lives in `core` so
//! the allowlist is shared with the target-neutral half. Credentials are NEVER
//! config: the session JWTs live in the secret store (key `session`).

use crate::core::ModuleConfig;

/// JSON Schema (draft-07) validated by the daemon before [`crate::ElderModule::init`].
pub const CONFIG_SCHEMA: &str = r#"{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "base_url": {
      "type": "string",
      "description": "Elder origin URL",
      "default": "https://elderrms.app"
    },
    "timeout_secs": {
      "type": "integer",
      "description": "HTTP request timeout in seconds",
      "minimum": 1,
      "maximum": 300,
      "default": 30
    },
    "idp_id": {
      "type": ["integer", "null"],
      "description": "Default OIDC IdP configuration id for login",
      "minimum": 1,
      "default": null
    },
    "login_port": {
      "type": "integer",
      "description": "Fixed loopback port for the OIDC redirect (0 = any free port)",
      "minimum": 0,
      "maximum": 65535,
      "default": 0
    },
    "login_timeout_secs": {
      "type": "integer",
      "description": "Seconds to wait for the IdP redirect after login starts",
      "minimum": 5,
      "maximum": 900,
      "default": 300
    }
  }
}"#;

/// Checks the semantic bounds the schema also states, so a config that never
/// went through the daemon's schema validation is still refused loudly.
pub fn validate(cfg: &ModuleConfig) -> Result<(), String> {
    let url = cfg.base_url.trim();
    if !url.starts_with("https://") {
        let loopback_http = url::Url::parse(url).ok().is_some_and(|u| {
            u.scheme() == "http"
                && matches!(u.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
        });
        if !loopback_http {
            return Err(
                "base_url must be https:// (plain http:// is allowed only for loopback hosts)"
                    .to_string(),
            );
        }
    }
    if !(1..=300).contains(&cfg.timeout_secs) {
        return Err("timeout_secs must be 1..=300".to_string());
    }
    if !(5..=900).contains(&cfg.login_timeout_secs) {
        return Err("login_timeout_secs must be 5..=900".to_string());
    }
    if cfg.idp_id.is_some_and(|id| id < 1) {
        return Err("idp_id must be >= 1".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(CONFIG_SCHEMA).expect("valid schema JSON");
        jsonschema::validator_for(&schema).expect("compile schema")
    }

    /// The defaults satisfy the schema and the semantic validation.
    #[test]
    fn schema_accepts_default_config() {
        let cfg = ModuleConfig::default();
        let val = serde_json::to_value(&cfg).expect("serialize default");
        assert!(validator().is_valid(&val));
        validate(&cfg).expect("defaults valid");
    }

    /// Empty and full documents are accepted; secrets and bad ranges are not.
    #[test]
    fn schema_accepts_known_keys_and_rejects_the_rest() {
        let v = validator();
        assert!(v.is_valid(&serde_json::json!({})));
        assert!(v.is_valid(&serde_json::json!({
            "base_url": "https://elder-alpha.penguintech.cloud:8443",
            "timeout_secs": 15, "idp_id": 3, "login_port": 8765, "login_timeout_secs": 120
        })));
        assert!(!v.is_valid(&serde_json::json!({ "token": "never-in-config" })));
        assert!(!v.is_valid(&serde_json::json!({ "client_secret": "x" })));
        assert!(!v.is_valid(&serde_json::json!({ "timeout_secs": 0 })));
        assert!(!v.is_valid(&serde_json::json!({ "login_timeout_secs": 1 })));
        assert!(!v.is_valid(&serde_json::json!({ "login_port": 70000 })));
        assert!(!v.is_valid(&serde_json::json!({ "idp_id": 0 })));
    }

    /// Drift guard: schema properties == `ModuleConfig` fields == `ConfigView`
    /// keys, so adding a field to one without the others fails here.
    #[test]
    fn schema_struct_and_view_describe_the_same_keys() {
        let schema: Value = serde_json::from_str(CONFIG_SCHEMA).expect("schema");
        let mut from_schema: Vec<String> = schema["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .cloned()
            .collect();
        let keys_of = |v: Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
            k.sort();
            k
        };
        from_schema.sort();
        let cfg = ModuleConfig::default();
        assert_eq!(
            from_schema,
            keys_of(serde_json::to_value(&cfg).expect("cfg"))
        );
        assert_eq!(
            from_schema,
            keys_of(serde_json::to_value(cfg.view()).expect("view"))
        );
    }

    /// Semantic validation refuses the same things the schema does.
    #[test]
    fn validate_rejects_out_of_range_values() {
        let bad = |f: &dyn Fn(&mut ModuleConfig)| {
            let mut c = ModuleConfig::default();
            f(&mut c);
            validate(&c).expect_err("must be refused")
        };
        assert!(bad(&|c| c.base_url = "ftp://x".into()).contains("base_url"));
        for url in [
            "http://elder.example",
            "http://127.0.0.1.evil.example",
            "http://user@evil.example/127.0.0.1",
        ] {
            assert!(bad(&|c| c.base_url = url.into()).contains("https"), "{url}");
        }
        for url in [
            "https://elderrms.app",
            "http://127.0.0.1:8080",
            "http://localhost:3000",
            "http://[::1]:9",
        ] {
            let c = ModuleConfig {
                base_url: url.into(),
                ..ModuleConfig::default()
            };
            validate(&c).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        assert!(bad(&|c| c.timeout_secs = 0).contains("timeout_secs"));
        assert!(bad(&|c| c.login_timeout_secs = 4).contains("login_timeout_secs"));
        assert!(bad(&|c| c.idp_id = Some(0)).contains("idp_id"));
    }
}
