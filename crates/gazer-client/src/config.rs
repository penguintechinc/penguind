//! Client configuration for [`crate::GazerClient`].
//!
//! Implements a custom [`std::fmt::Debug`] that redacts `token` so credentials
//! cannot leak into logs, panic messages, or test output.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Default Waddles hub origin URL.
pub const DEFAULT_HUB_URL: &str = "https://waddles.app";

/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Configuration for [`crate::GazerClient`].
#[derive(Clone)]
pub struct GazerClientConfig {
    /// Hub origin URL (e.g. `https://waddles.app` or `http://127.0.0.1:8080`).
    /// Trailing slashes and a trailing `/api/v1` suffix are normalized away.
    pub hub_url: String,
    /// Community UUID (or numeric ID) that admin/member requests target.
    pub community_id: String,
    /// Bearer token (`cat` / `token`) from the host secret store.
    pub token: String,
    /// Optional path to a PEM-encoded CA certificate bundle for custom/self-signed
    /// hub TLS endpoints.
    pub ca_cert_path: Option<PathBuf>,
    /// Per-request HTTP timeout.
    pub timeout: Duration,
}

impl Default for GazerClientConfig {
    /// Returns the default value for this type.
    fn default() -> Self {
        Self {
            hub_url: DEFAULT_HUB_URL.to_string(),
            community_id: String::new(),
            token: String::new(),
            ca_cert_path: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        }
    }
}

impl fmt::Debug for GazerClientConfig {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GazerClientConfig")
            .field("hub_url", &self.hub_url)
            .field("community_id", &self.community_id)
            .field(
                "token",
                if self.token.is_empty() {
                    &"<empty>"
                } else {
                    &"<redacted>"
                },
            )
            .field("ca_cert_path", &self.ca_cert_path)
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_token() {
        let cfg = GazerClientConfig {
            hub_url: "https://waddles.app".to_string(),
            community_id: "comm-123".to_string(),
            token: "wdl_c_supersecretvalue".to_string(),
            ca_cert_path: None,
            timeout: Duration::from_secs(10),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("wdl_c_supersecretvalue"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn default_has_expected_hub_url_and_timeout() {
        let cfg = GazerClientConfig::default();
        assert_eq!(cfg.hub_url, DEFAULT_HUB_URL);
        assert_eq!(cfg.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        assert!(cfg.token.is_empty());
    }
}
