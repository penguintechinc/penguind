//! Client configuration: which Elder origin and how long a request may take.

use std::time::Duration;

/// Elder's production origin (`~/.claude/rules/penguintech.md` product table).
pub const DEFAULT_BASE_URL: &str = "https://elderrms.app";

/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long before access-token expiry the client refreshes proactively.
pub const DEFAULT_REFRESH_SKEW: Duration = Duration::from_secs(60);

/// Configuration for [`crate::ElderClient`].
#[derive(Debug, Clone)]
pub struct Config {
    /// Elder origin, e.g. `https://elderrms.app`. A trailing slash and a
    /// trailing `/api/v1` are normalised away by [`crate::ElderClient::new`].
    pub base_url: String,
    /// Per-request timeout for the whole HTTP client.
    pub timeout: Duration,
    /// Refresh the access token when it expires within this window.
    pub refresh_skew: Duration,
}

impl Default for Config {
    /// Points at the real Elder origin with the default timeout and skew.
    fn default() -> Self {
        Config {
            base_url: DEFAULT_BASE_URL.to_string(),
            timeout: DEFAULT_TIMEOUT,
            refresh_skew: DEFAULT_REFRESH_SKEW,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default targets the real origin with a 30s timeout and 60s skew.
    #[test]
    fn default_points_at_the_real_origin() {
        let config = Config::default();
        assert_eq!(config.base_url, "https://elderrms.app");
        assert_eq!(config.timeout, Duration::from_secs(30));
        assert_eq!(config.refresh_skew, Duration::from_secs(60));
    }
}
