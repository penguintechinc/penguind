//! `license_verify`: host-side verification of the calling module's own
//! license. The key is read from the module config here, on the host; the
//! guest sends only its module id and receives only `{valid, tier, features}`.

use std::sync::Arc;

use async_trait::async_trait;
use penguin_sdk::LicenseChecker;
use serde_json::{Value, json};

use super::{Refusal, ToolExecutor, refuse};

/// Feature flag gating the executor (unseen = off, fail loud).
pub const WASM_LICENSE_VERIFY_FLAG: &str = "penguind.wasm-license-verify";

/// What a [`LicenseVerifier`] concluded about a key. Deliberately has no field
/// that could carry the key back to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LicenseVerdict {
    /// The key is entitled.
    pub valid: bool,
    /// The license tier (empty when not valid).
    pub tier: String,
    /// Entitled feature names.
    pub features: Vec<String>,
}

/// Verifies a license key against the license service (with its offline cache).
/// Implementations never fail: unreachable server + no cache is `valid: false`.
#[async_trait]
pub trait LicenseVerifier: Send + Sync {
    /// Verifies `key`.
    async fn verify(&self, key: &str) -> LicenseVerdict;
}

/// The production [`LicenseVerifier`]: the daemon's `penguin-licensing` client
/// against the license server, with a per-module on-disk cache so an
/// unreachable server serves the last-known entitlements.
pub struct LicenseServerVerifier {
    base_url: String,
    cache_dir: Option<std::path::PathBuf>,
}

impl LicenseServerVerifier {
    /// `base_url` empty = the library default (`license.penguintech.io`).
    /// `cache_dir` must be private to one module: the cache file is not keyed.
    pub fn new(base_url: &str, cache_dir: Option<std::path::PathBuf>) -> Self {
        Self {
            base_url: base_url.to_string(),
            cache_dir,
        }
    }
}

#[async_trait]
impl LicenseVerifier for LicenseServerVerifier {
    /// Rejected and unverifiable keys are both `valid: false` (fail closed);
    /// a cached grant is served when the server cannot be reached.
    async fn verify(&self, key: &str) -> LicenseVerdict {
        let client =
            penguin_licensing::LicenseClient::new(penguin_licensing::LicenseClientOptions {
                license_key: key.to_string(),
                base_url: self.base_url.clone(),
                cache_dir: self.cache_dir.clone(),
                ..Default::default()
            });
        match client.verify().await {
            penguin_licensing::VerifyOutcome::Valid { tier, features, .. } => LicenseVerdict {
                valid: true,
                tier,
                features,
            },
            penguin_licensing::VerifyOutcome::Rejected
            | penguin_licensing::VerifyOutcome::Unverifiable => LicenseVerdict::default(),
        }
    }
}

/// Backs `license_verify` for one module.
pub struct LicenseVerifyExecutor {
    key: String,
    flags: Arc<dyn LicenseChecker>,
    verifier: Arc<dyn LicenseVerifier>,
}

impl LicenseVerifyExecutor {
    /// Reads `license.license_key` from the module's raw YAML config (empty or
    /// absent = no key, which verifies as invalid). `flags` is consulted on
    /// every call so the gate tracks the live flag.
    pub fn new(
        config_yaml: &[u8],
        flags: Arc<dyn LicenseChecker>,
        verifier: Arc<dyn LicenseVerifier>,
    ) -> Result<Self, String> {
        let key = if config_yaml.is_empty() {
            String::new()
        } else {
            let cfg: Value = serde_norway::from_slice(config_yaml).map_err(|e| e.to_string())?;
            cfg["license"]["license_key"]
                .as_str()
                .unwrap_or("")
                .to_string()
        };
        Ok(Self {
            key,
            flags,
            verifier,
        })
    }
}

#[async_trait]
impl ToolExecutor for LicenseVerifyExecutor {
    fn id(&self) -> &str {
        "license_verify"
    }

    async fn execute(&self, _args: Value) -> Result<Value, String> {
        if !self.flags.feature_enabled(WASM_LICENSE_VERIFY_FLAG) {
            tracing::warn!(
                flag = WASM_LICENSE_VERIFY_FLAG,
                "license_verify refused: flag off"
            );
            return Err(refuse(
                Refusal::Disabled,
                &format!("license_verify is disabled ({WASM_LICENSE_VERIFY_FLAG} is off)"),
            ));
        }
        let verdict = if self.key.is_empty() {
            LicenseVerdict::default()
        } else {
            self.verifier.verify(&self.key).await
        };
        tracing::info!(valid = verdict.valid, tier = %verdict.tier, "license_verify");
        Ok(json!({
            "valid": verdict.valid,
            "tier": verdict.tier,
            "features": verdict.features,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Flag(bool);
    impl LicenseChecker for Flag {
        fn feature_enabled(&self, key: &str) -> bool {
            self.0 && key == WASM_LICENSE_VERIFY_FLAG
        }
        fn tier(&self) -> String {
            String::new()
        }
    }

    #[derive(Default)]
    struct Fake(Mutex<Vec<String>>);
    #[async_trait]
    impl LicenseVerifier for Fake {
        async fn verify(&self, key: &str) -> LicenseVerdict {
            self.0.lock().expect("lock").push(key.to_string());
            LicenseVerdict {
                valid: key == "GOOD",
                tier: "pro".into(),
                features: vec!["f".into()],
            }
        }
    }

    fn exec(yaml: &[u8], on: bool, fake: Arc<Fake>) -> LicenseVerifyExecutor {
        LicenseVerifyExecutor::new(yaml, Arc::new(Flag(on)), fake).expect("exec")
    }

    #[tokio::test]
    async fn valid_key_returns_only_the_three_fields() {
        let fake = Arc::new(Fake::default());
        let e = exec(b"license:\n  license_key: GOOD\n", true, fake.clone());
        let out = e.execute(json!({})).await.expect("ok");
        assert_eq!(
            out,
            json!({"valid": true, "tier": "pro", "features": ["f"]})
        );
        assert_eq!(*fake.0.lock().expect("lock"), ["GOOD".to_string()]);
        assert!(!out.to_string().contains("GOOD"));
    }

    #[tokio::test]
    async fn bad_missing_or_empty_key_is_invalid_not_an_error() {
        let fake = Arc::new(Fake::default());
        for yaml in [
            &b"license:\n  license_key: BAD\n"[..],
            b"",
            b"a: 1\n",
            b"license:\n  license_key: ''\n",
        ] {
            let e = exec(yaml, true, fake.clone());
            let out = e.execute(json!({})).await.expect("ok");
            assert_eq!(out["valid"], false);
        }
        // Keyless configs never reach the verifier (no network for nothing).
        assert_eq!(fake.0.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn flag_off_fails_loud_without_verifying() {
        let fake = Arc::new(Fake::default());
        let e = exec(b"license:\n  license_key: GOOD\n", false, fake.clone());
        let err = e.execute(json!({})).await.expect_err("refused");
        let (kind, msg) = super::super::classify(err);
        assert_eq!(kind, Some(Refusal::Disabled));
        let err = msg;
        assert!(err.contains(WASM_LICENSE_VERIFY_FLAG));
        assert!(!err.contains("GOOD"));
        assert!(fake.0.lock().expect("lock").is_empty());
    }

    #[test]
    fn bad_yaml_is_a_construction_error() {
        let r =
            LicenseVerifyExecutor::new(b": : [", Arc::new(Flag(true)), Arc::new(Fake::default()));
        assert!(r.is_err());
    }
}
