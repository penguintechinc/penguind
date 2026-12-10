//! `config_read`: dot-path lookup into the module's schema-validated config.

use async_trait::async_trait;
use serde_json::{Value, json};

use super::ToolExecutor;

/// Backs `config_read` with the module's YAML config (already validated by the
/// daemon). Modules never read config files themselves.
pub struct ConfigReadExecutor {
    config: Value,
}

impl ConfigReadExecutor {
    /// Parses the raw YAML bytes; empty config is an empty object.
    pub fn new(yaml: &[u8]) -> Result<Self, String> {
        if yaml.is_empty() {
            return Ok(Self { config: json!({}) });
        }
        let config: Value = serde_norway::from_slice(yaml).map_err(|e| e.to_string())?;
        Ok(Self { config })
    }
}

/// Key-name fragments (matched case-insensitively) that mark a config value as
/// a credential the guest must never receive.
const SENSITIVE: [&str; 8] = [
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "api_key",
    "private_key",
    "license_key",
];

/// Whether a config key names a credential.
fn is_sensitive(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| lower.contains(s))
}

/// Removes every credential-named entry, at any depth (including inside arrays).
fn strip_sensitive(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !is_sensitive(k))
                .map(|(k, v)| (k.clone(), strip_sensitive(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(strip_sensitive).collect()),
        other => other.clone(),
    }
}

#[async_trait]
impl ToolExecutor for ConfigReadExecutor {
    fn id(&self) -> &str {
        "config_read"
    }

    async fn execute(&self, args: Value) -> Result<Value, String> {
        let path = args["path"].as_str().unwrap_or("");
        let mut node = &self.config;
        for part in path.split('.').filter(|p| !p.is_empty()) {
            if is_sensitive(part) {
                tracing::warn!("config_read of a credential path refused");
                return Err(super::refuse(
                    super::Refusal::Forbidden,
                    "config path is a credential",
                ));
            }
            node = node
                .get(part)
                .ok_or_else(|| format!("config path not found: {path}"))?;
        }
        Ok(json!({ "path": path, "value": strip_sensitive(node) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &[u8] = b"a:\n  b: 42\n  API_Key: k1\ndoh:\n  auth_token: 123456\n  url: u\n  nested:\n    Secret: {x: 1}\n    ok: true\n  list:\n    - {name: n, password: p}\nlicense:\n  license_key: KEY-LEAK\n  server: s\n";

    #[tokio::test]
    async fn direct_credential_reads_are_denied() {
        let e = ConfigReadExecutor::new(YAML).expect("cfg");
        for path in [
            "license.license_key",
            "doh.auth_token",
            "a.api_key",
            "doh.nested.secret",
        ] {
            let err = e.execute(json!({"path": path})).await.expect_err(path);
            assert_eq!(
                super::super::classify(err.clone()).0,
                Some(super::super::Refusal::Forbidden),
                "{err}"
            );
            assert!(!err.contains("KEY-LEAK"));
        }
    }

    #[tokio::test]
    async fn parent_reads_drop_credential_leaves_at_any_depth_and_type() {
        let e = ConfigReadExecutor::new(YAML).expect("cfg");
        let out = e.execute(json!({"path": ""})).await.expect("root");
        let text = out.to_string();
        for leak in ["KEY-LEAK", "123456", "k1", "\"p\""] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        assert_eq!(out["value"]["a"], json!({"b": 42}));
        assert_eq!(out["value"]["doh"]["nested"], json!({"ok": true}));
        assert_eq!(out["value"]["doh"]["list"], json!([{"name": "n"}]));
        assert_eq!(out["value"]["license"], json!({"server": "s"}));
    }

    #[tokio::test]
    async fn plain_reads_still_work() {
        let e = ConfigReadExecutor::new(YAML).expect("cfg");
        assert_eq!(
            e.execute(json!({"path": "a.b"})).await.expect("ok")["value"],
            42
        );
        assert!(e.execute(json!({"path": "nope"})).await.is_err());
    }
}
