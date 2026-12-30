//! [`elder_client::TokenStore`] backed by the daemon's per-module secret
//! store. The access/refresh pair is one JSON secret (`session`) so a
//! rotated pair is replaced atomically; it never touches config, args, env
//! or logs.

use std::sync::Arc;

use async_trait::async_trait;
use elder_client::{ElderError, TokenStore, Tokens};
use penguin_sdk::{SecretError, SecretStore};

/// The secret key holding the session JSON (module-namespaced by the host).
pub(crate) const SESSION_KEY: &str = "session";

/// Persists Elder session tokens in platform secure storage.
pub(crate) struct SecretTokenStore {
    secrets: Arc<dyn SecretStore>,
}

impl SecretTokenStore {
    /// Wraps the module's secret store.
    pub(crate) fn new(secrets: Arc<dyn SecretStore>) -> Self {
        Self { secrets }
    }
}

#[async_trait]
impl TokenStore for SecretTokenStore {
    /// Reads and decodes the stored session; `NotFound` means no session.
    async fn load(&self) -> Result<Option<Tokens>, ElderError> {
        match self.secrets.get(SESSION_KEY).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|_| {
                ElderError::Store("stored session is unreadable; log in again".into())
            }),
            Err(SecretError::NotFound) => Ok(None),
            Err(err) => Err(ElderError::Store(err.to_string())),
        }
    }

    /// Replaces the stored session with `tokens`.
    async fn save(&self, tokens: &Tokens) -> Result<(), ElderError> {
        let bytes = serde_json::to_vec(tokens).map_err(|err| ElderError::Store(err.to_string()))?;
        self.secrets
            .set(SESSION_KEY, &bytes)
            .await
            .map_err(|err| ElderError::Store(err.to_string()))
    }

    /// Deletes the stored session; absent is fine.
    async fn clear(&self) -> Result<(), ElderError> {
        match self.secrets.delete(SESSION_KEY).await {
            Ok(()) | Err(SecretError::NotFound) => Ok(()),
            Err(err) => Err(ElderError::Store(err.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::InMemorySecretStore;

    /// Save -> load round-trips and clear removes; clearing twice is fine.
    #[tokio::test]
    async fn round_trips_and_clears() {
        let secrets = Arc::new(InMemorySecretStore::default());
        let store = SecretTokenStore::new(secrets.clone());
        assert!(store.load().await.unwrap().is_none());
        let tokens = Tokens {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_at: Some(9),
        };
        store.save(&tokens).await.unwrap();
        assert_eq!(store.load().await.unwrap(), Some(tokens));
        store.clear().await.unwrap();
        store.clear().await.unwrap();
        assert!(store.load().await.unwrap().is_none());
    }

    /// A corrupt secret is an error that does not echo its contents.
    #[tokio::test]
    async fn corrupt_session_is_a_clean_error() {
        let secrets = Arc::new(InMemorySecretStore::default());
        secrets.set(SESSION_KEY, b"{not json SECRET").await.unwrap();
        let err = SecretTokenStore::new(secrets).load().await.unwrap_err();
        assert!(!err.to_string().contains("SECRET"), "{err}");
    }
}
