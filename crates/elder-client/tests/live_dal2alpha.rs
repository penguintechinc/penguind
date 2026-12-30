//! Live tests against Elder on dal2alpha. `#[ignore]`d by default; run via
//! `make test-live-dal2alpha` (or `scripts/live/dal2alpha.sh elder`). They
//! fail -- never skip -- when the environment is incomplete.
//!
//! Only the unauthenticated surface is exercised: Elder's login is an
//! interactive OIDC browser flow and no non-interactive token is provisioned
//! for dal2alpha, so `whoami`/`issues` have no live coverage here.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use elder_client::{Config, ElderClient, ElderError, TokenStore, Tokens};
use penguin_client_opts::ConnectOptions;

/// Token store that never holds anything: the live tests are unauthenticated.
#[derive(Default)]
struct EmptyStore(Mutex<Option<Tokens>>);

#[async_trait]
impl TokenStore for EmptyStore {
    async fn load(&self) -> Result<Option<Tokens>, ElderError> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn save(&self, tokens: &Tokens) -> Result<(), ElderError> {
        *self.0.lock().unwrap() = Some(tokens.clone());
        Ok(())
    }
    async fn clear(&self) -> Result<(), ElderError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

/// Reads a required live-test env var, failing the test when unset.
fn require_env(name: &str) -> String {
    assert_eq!(
        std::env::var("PENGUIN_LIVE").as_deref(),
        Ok("dal2alpha"),
        "PENGUIN_LIVE=dal2alpha is required for live tests"
    );
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("live test requires env var {name}"),
    }
}

/// Builds a client against the live base URL (self-signed TLS accepted only
/// for loopback URLs).
fn client() -> ElderClient {
    let base_url = require_env("ELDER_LIVE_BASE_URL");
    let options = ConnectOptions {
        cf_access: penguin_client_opts::CfAccess::from_env().expect("CF Access env"),
        insecure_loopback_tls: base_url.starts_with("https://127.0.0.1"),
    };
    ElderClient::new_with_options(
        Config {
            base_url,
            ..Config::default()
        },
        Arc::new(EmptyStore::default()),
        options,
    )
    .expect("build live client")
}

/// `/healthz` and `/api/v1/status` round-trip against the real server.
#[tokio::test]
#[ignore = "live: needs PENGUIN_LIVE=dal2alpha and a reachable dal2alpha Elder"]
async fn live_health_and_status_round_trip() {
    let client = client();
    let health = client.healthz().await.expect("healthz");
    assert_eq!(health.status, "healthy");
    let status = client.status().await.expect("status");
    assert_eq!(status.service, "elder");
    assert_eq!(status.status, "operational");
    assert!(!status.version.is_empty());
}
