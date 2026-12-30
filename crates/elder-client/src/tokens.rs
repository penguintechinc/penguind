//! The session token pair and the storage seam the caller implements.
//!
//! The client never persists tokens itself: the module supplies a
//! [`TokenStore`] backed by the daemon's secret store, so tokens live only in
//! platform secure storage. [`Tokens`] redacts itself in `Debug`.

use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::ElderError;

/// An access/refresh JWT pair plus the access token's expiry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tokens {
    /// The bearer access token.
    pub access_token: String,
    /// The refresh token (rotated by Elder's portal refresh).
    pub refresh_token: String,
    /// Access-token expiry, epoch seconds, when known.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

impl fmt::Debug for Tokens {
    /// Never prints token material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Where the session tokens live between calls (the secret store).
#[async_trait]
pub trait TokenStore: Send + Sync {
    /// Loads the stored tokens, `None` when no session exists.
    async fn load(&self) -> Result<Option<Tokens>, ElderError>;
    /// Replaces the stored tokens (both tokens together: Elder rotates them).
    async fn save(&self, tokens: &Tokens) -> Result<(), ElderError>;
    /// Removes the stored session (a no-op when none exists).
    async fn clear(&self) -> Result<(), ElderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Debug` never leaks either token.
    #[test]
    fn debug_redacts_tokens() {
        let tokens = Tokens {
            access_token: "AAA-secret".into(),
            refresh_token: "RRR-secret".into(),
            expires_at: Some(5),
        };
        let shown = format!("{tokens:?}");
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("expires_at"));
    }
}
