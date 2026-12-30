//! `penguin_sdk::Module` implementation for `gazer`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use gazer_client::{GazerClient, GazerClientConfig, GazerError};
use penguin_sdk::{
    CommandResult, CommandSpec, HealthLevel, HealthReport, HostServices, Logger, Module,
    ModuleError, ModuleInfo, ModuleState, SecretError, SecretStore, Status,
};

use crate::commands;
use crate::config::ModuleConfig;
use crate::metrics::GazerMetrics;

/// PostHog flag gating the whole gazer module; default OFF (unseen = off).
pub const GAZER_FLAG: &str = "penguind.gazer";

/// Fail-loud refusal used when [`GAZER_FLAG`] is off.
fn flag_off_error() -> ModuleError {
    ModuleError::new(format!(
        "gazer is disabled: feature flag '{GAZER_FLAG}' is off"
    ))
}

const AUTH_CACHE_TTL: Duration = Duration::from_secs(5);
const AUTH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Secret keys checked in order during `init` (never read from config or CLI args).
const SECRET_KEYS: [&str; 2] = ["cat", "token"];

/// Outcome of the most recent hub authentication probe.
/// Drives the module's health report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthState {
    Ok,
    Unauthorized,
    PaymentRequired,
    Unreachable,
}

impl AuthState {
    /// Returns the stable lowercase label for this auth state.
    /// Used in status output and metrics.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unauthorized => "unauthorized",
            Self::PaymentRequired => "payment_required",
            Self::Unreachable => "unreachable",
        }
    }
}

/// A probe result plus the time it was taken.
/// Cached so health checks do not hammer the hub.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuthProbe {
    pub(crate) state: AuthState,
    pub(crate) checked_at: SystemTime,
}

/// Shared interior state of a `GazerModule`.
/// Set once at `init` and read by commands and health checks.
struct Inner {
    host: OnceLock<Arc<dyn HostServices>>,
    config: OnceLock<ModuleConfig>,
    client: OnceLock<Arc<GazerClient>>,
    metrics: OnceLock<GazerMetrics>,
    token_present: AtomicBool,
    running: AtomicBool,
    last_probe: StdMutex<Option<AuthProbe>>,
}

impl Inner {
    const UNINITIALISED: &'static str = "gazer module used before init";

    /// Builds an un-initialised module.
    /// All state is populated later by `init`.
    fn new() -> Self {
        Self {
            host: OnceLock::new(),
            config: OnceLock::new(),
            client: OnceLock::new(),
            metrics: OnceLock::new(),
            token_present: AtomicBool::new(false),
            running: AtomicBool::new(false),
            last_probe: StdMutex::new(None),
        }
    }
}

/// Standalone `gazer` module wrapping [`gazer_client::GazerClient`].
#[derive(Clone)]
pub struct GazerModule {
    inner: Arc<Inner>,
}

impl Default for GazerModule {
    /// Returns the default value for this type.
    fn default() -> Self {
        Self::new()
    }
}

impl GazerModule {
    /// Constructs a fresh, un-initialised [`GazerModule`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner::new()),
        }
    }

    /// Returns the host services handle.
    /// Panics if called before `init`.
    pub(crate) fn host(&self) -> &Arc<dyn HostServices> {
        self.inner.host.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the parsed module config.
    /// Panics if called before `init`.
    pub(crate) fn config(&self) -> &ModuleConfig {
        self.inner.config.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the shared hub client.
    /// Panics if called before `init`.
    pub(crate) fn client(&self) -> &Arc<GazerClient> {
        self.inner.client.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the registered metric handles.
    /// Panics if called before `init`.
    pub(crate) fn metrics(&self) -> &GazerMetrics {
        self.inner.metrics.get().expect(Inner::UNINITIALISED)
    }

    /// Reports whether a hub token was found at init.
    /// Used by status and health without exposing the token.
    pub(crate) fn token_present(&self) -> bool {
        self.inner.token_present.load(Ordering::SeqCst)
    }

    /// Runs `fut` and increments `gazer_api_requests_total` and (on error)
    /// `gazer_api_errors_total`.
    pub(crate) async fn call<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, GazerError>>,
    ) -> Result<T, GazerError> {
        self.metrics().api_requests_total.inc();
        let result = fut.await;
        if result.is_err() {
            self.metrics().api_errors_total.inc();
        }
        result
    }

    /// Cached auth/connectivity probe shared by `status()` and `health()`.
    pub(crate) async fn probe_auth(&self) -> AuthProbe {
        {
            let cached = self.inner.last_probe.lock().expect("probe mutex poisoned");
            if let Some(probe) = *cached
                && let Ok(age) = SystemTime::now().duration_since(probe.checked_at)
                && age < AUTH_CACHE_TTL
            {
                return probe;
            }
        }

        let client = self.client();
        let attempt = self.call(client.get_stream_status());
        let state = match tokio::time::timeout(AUTH_PROBE_TIMEOUT, attempt).await {
            Ok(Ok(_)) => AuthState::Ok,
            Ok(Err(GazerError::Unauthorized { .. } | GazerError::Forbidden { .. })) => {
                AuthState::Unauthorized
            }
            Ok(Err(GazerError::PaymentRequired { .. })) => AuthState::PaymentRequired,
            Ok(Err(_)) | Err(_) => AuthState::Unreachable,
        };
        let probe = AuthProbe {
            state,
            checked_at: SystemTime::now(),
        };
        *self.inner.last_probe.lock().expect("probe mutex poisoned") = Some(probe);
        probe
    }
}

/// [`penguin_sdk::Factory`] for the built-in `"gazer"` module.
pub fn factory() -> Box<dyn Module> {
    Box::new(GazerModule::new())
}

/// Reads the hub token from the host secret store, trying each known key.
/// `NotFound` means "not configured" (empty token); any other store error is
/// logged and returned so it is never mistaken for a missing token.
async fn load_token_from_secrets(
    secrets: &dyn SecretStore,
    logger: &dyn Logger,
) -> Result<String, ModuleError> {
    for key in SECRET_KEYS {
        match secrets.get(key).await {
            Ok(bytes) => {
                let value = String::from_utf8_lossy(&bytes).trim().to_string();
                if !value.is_empty() {
                    return Ok(value);
                }
            }
            Err(SecretError::NotFound) => {}
            Err(err) => {
                logger.error(
                    "gazer secret store read failed",
                    &[("key", key), ("error", &err.to_string())],
                );
                return Err(ModuleError::new(format!(
                    "read gazer secret '{key}': {err}"
                )));
            }
        }
    }
    Ok(String::new())
}

#[async_trait]
impl Module for GazerModule {
    /// Returns static module identity metadata.
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: "gazer".to_string(),
            version: "1.0.0".to_string(),
            description: "Streaming, output destination, and call-room CLI over Waddles hub-api"
                .to_string(),
            license_feature: String::new(),
        }
    }

    /// Parses config, loads the token, builds the client and metrics.
    /// Fails if the module was already initialised.
    async fn init(&self, host: Arc<dyn HostServices>) -> Result<(), ModuleError> {
        if self.inner.client.get().is_some() {
            return Err(ModuleError::new("gazer module already initialised"));
        }
        if !host.license().feature_enabled(GAZER_FLAG) {
            host.logger().warn(
                "gazer refused to initialise: feature flag is off",
                &[("flag", GAZER_FLAG)],
            );
            return Err(flag_off_error());
        }
        let raw = host.config();
        let cfg: ModuleConfig = if raw.is_empty() {
            ModuleConfig::default()
        } else {
            serde_norway::from_slice(&raw)
                .map_err(|err| ModuleError::new(format!("parse gazer config: {err}")))?
        };

        let token =
            load_token_from_secrets(host.secrets().as_ref(), host.logger().as_ref()).await?;
        let token_present = !token.is_empty();

        let client_cfg = GazerClientConfig {
            hub_url: cfg.hub_url.clone(),
            community_id: cfg.community_id.clone(),
            token,
            ca_cert_path: cfg.ca_cert_path.as_deref().map(PathBuf::from),
            timeout: Duration::from_secs(cfg.timeout_secs.max(1)),
        };
        let client = GazerClient::new(client_cfg)
            .map_err(|err| ModuleError::new(format!("create gazer client: {err}")))?;

        let metrics = GazerMetrics::register(host.metrics().as_ref())
            .map_err(|err| ModuleError::new(format!("register gazer metrics: {err}")))?;

        host.logger().info(
            "gazer module initialized",
            &[
                ("hub_url", cfg.hub_url.as_str()),
                ("community_id", cfg.community_id.as_str()),
                ("token_present", &token_present.to_string()),
            ],
        );

        self.inner
            .token_present
            .store(token_present, Ordering::SeqCst);
        let _ = self.inner.client.set(Arc::new(client));
        let _ = self.inner.host.set(host);
        let _ = self.inner.config.set(cfg);
        let _ = self.inner.metrics.set(metrics);

        Ok(())
    }

    /// Marks the module running; idempotent.
    async fn start(&self) -> Result<(), ModuleError> {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.metrics().up.set(1.0);
        self.host().logger().info("gazer module started", &[]);
        Ok(())
    }

    /// Marks the module stopped; idempotent.
    async fn stop(&self) -> Result<(), ModuleError> {
        if !self.inner.running.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        self.metrics().up.set(0.0);
        self.host().logger().info("gazer module stopped", &[]);
        Ok(())
    }

    /// Reports run state and non-secret detail fields.
    async fn status(&self) -> Result<Status, ModuleError> {
        let running = self.inner.running.load(Ordering::SeqCst);
        let state = if running {
            ModuleState::Running
        } else {
            ModuleState::Stopped
        };
        let probe = self.probe_auth().await;
        let mut detail = HashMap::new();
        detail.insert("hub_url".to_string(), self.config().hub_url.clone());
        detail.insert(
            "community_id".to_string(),
            self.config().community_id.clone(),
        );
        detail.insert("auth".to_string(), probe.state.as_str().to_string());
        detail.insert(
            "token_present".to_string(),
            self.token_present().to_string(),
        );
        Ok(Status { state, detail })
    }

    /// Reports health from a cached hub authentication probe.
    async fn health(&self) -> HealthReport {
        let probe = self.probe_auth().await;
        let (level, message) = match probe.state {
            AuthState::Ok => (HealthLevel::Healthy, "OK".to_string()),
            AuthState::Unauthorized => (
                HealthLevel::Degraded,
                "hub rejected credentials".to_string(),
            ),
            AuthState::PaymentRequired => (
                HealthLevel::Degraded,
                "plan upgrade required (HTTP 402)".to_string(),
            ),
            AuthState::Unreachable => (HealthLevel::Degraded, "hub unreachable".to_string()),
        };
        HealthReport {
            level,
            message,
            checked_at: probe.checked_at,
        }
    }

    /// Returns the gazer command tree.
    fn commands(&self) -> Vec<CommandSpec> {
        commands::command_tree()
    }

    /// Routes a command invocation to its handler.
    async fn dispatch(
        &self,
        path: &[String],
        flags: &HashMap<String, String>,
        args: &[String],
    ) -> Result<CommandResult, ModuleError> {
        if let Some(host) = self.inner.host.get()
            && !host.license().feature_enabled(GAZER_FLAG)
        {
            return Err(flag_off_error());
        }
        commands::dispatch(self, path, flags, args).await
    }

    /// Returns the JSON schema for the module config.
    fn config_schema(&self) -> Option<Vec<u8>> {
        Some(crate::config::CONFIG_SCHEMA.as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeHost;
    use penguin_sdk::SecretStore;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const COMM_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    /// Secret store whose every read fails with a non-NotFound error.
    struct BrokenStore;

    #[async_trait]
    impl SecretStore for BrokenStore {
        /// Always fails, simulating an unavailable backend.
        async fn get(&self, _key: &str) -> Result<Vec<u8>, SecretError> {
            Err(SecretError::Other("backend down".to_string()))
        }
        /// Unused in these tests.
        async fn set(&self, _key: &str, _value: &[u8]) -> Result<(), SecretError> {
            Ok(())
        }
        /// Unused in these tests.
        async fn delete(&self, _key: &str) -> Result<(), SecretError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn secret_store_errors_are_not_treated_as_missing_token() {
        let logger = crate::testutil::RecordingLogger::default();
        let err = load_token_from_secrets(&BrokenStore, &logger)
            .await
            .expect_err("store error must propagate");
        assert!(err.to_string().contains("backend down"));
        assert!(
            logger
                .lines()
                .join("\n")
                .contains("secret store read failed")
        );

        // NotFound is the benign "no token configured" case.
        let empty = crate::testutil::InMemorySecretStore::default();
        let token = load_token_from_secrets(&empty, &logger).await.unwrap();
        assert!(token.is_empty());
    }

    #[tokio::test]
    async fn second_init_fails_loudly_and_keeps_first_state() {
        let dir = tempfile::tempdir().unwrap();
        let module = GazerModule::new();
        module
            .init(Arc::new(FakeHost::new(dir.path().to_path_buf())))
            .await
            .expect("first init");
        let err = module
            .init(Arc::new(FakeHost::new(dir.path().to_path_buf())))
            .await
            .expect_err("second init must fail");
        assert!(err.to_string().contains("already initialised"));
    }

    #[tokio::test]
    async fn init_refused_with_clear_error_when_flag_off() {
        let dir = tempfile::tempdir().unwrap();
        let host = FakeHost::new(dir.path().to_path_buf()).with_flags(false);
        let module = GazerModule::new();
        let err = module
            .init(Arc::new(host))
            .await
            .expect_err("flag off must refuse init");
        let msg = err.to_string();
        assert!(
            msg.contains("penguind.gazer") && msg.contains("off"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn dispatch_refused_when_flag_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let module = GazerModule::new();
        let off = Arc::new(FakeHost::new(dir.path().to_path_buf()).with_flags(false));
        // Host installed directly: init itself would refuse with the flag off.
        let _ = module.inner.host.set(off);
        let err = module
            .dispatch(&["status".to_string()], &HashMap::new(), &[])
            .await
            .expect_err("flag off must refuse dispatch");
        assert!(err.to_string().contains("penguind.gazer"));
    }

    #[tokio::test]
    async fn init_loads_token_from_cat_or_token_secret_and_never_logs_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        host.secrets
            .set("token", b"wdl_c_secret_fallback")
            .await
            .unwrap();
        host.config = serde_json::to_vec(&serde_json::json!({
            "hub_url": "https://waddles.app",
            "community_id": COMM_ID,
            "timeout_secs": 20
        }))
        .unwrap();
        let logger = host.logger.clone();

        let module = GazerModule::new();
        module.init(Arc::new(host)).await.expect("init succeeds");
        assert!(module.token_present());

        let logged = logger.lines().join("\n");
        assert!(!logged.contains("wdl_c_secret_fallback"));
    }

    #[tokio::test]
    async fn health_and_status_degrade_gracefully_offline_and_on_auth_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/admin/{COMM_ID}/streams/status")))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "success": false,
                "error": "forbidden"
            })))
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        host.secrets.set("cat", b"wdl_c_test").await.unwrap();
        host.config = serde_json::to_vec(&serde_json::json!({
            "hub_url": server.uri(),
            "community_id": COMM_ID
        }))
        .unwrap();

        let module = GazerModule::new();
        module.init(Arc::new(host)).await.expect("init");
        module.start().await.expect("start");

        let report = module.health().await;
        assert_eq!(report.level, HealthLevel::Degraded);
        assert!(report.message.contains("credentials"));

        let st = module.status().await.expect("status");
        assert_eq!(st.state, ModuleState::Running);
        assert_eq!(
            st.detail.get("auth").map(String::as_str),
            Some("unauthorized")
        );
        assert_eq!(module.metrics().api_requests_total.get(), 1.0);
        assert_eq!(module.metrics().api_errors_total.get(), 1.0);

        // Cached probe should not issue another HTTP request within TTL.
        let _ = module.health().await;
        assert_eq!(module.metrics().api_requests_total.get(), 1.0);

        module.stop().await.expect("stop");
        assert_eq!(module.metrics().up.get(), 0.0);
    }

    #[tokio::test]
    async fn offline_hub_degrades_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = FakeHost::new(dir.path().to_path_buf());
        host.config = serde_json::to_vec(&serde_json::json!({
            "hub_url": "http://127.0.0.1:1",
            "community_id": COMM_ID,
            "timeout_secs": 1
        }))
        .unwrap();

        let module = GazerModule::new();
        module
            .init(Arc::new(host))
            .await
            .expect("init never fails offline");
        let report = module.health().await;
        assert_eq!(report.level, HealthLevel::Degraded);
        assert!(report.message.contains("unreachable"));
    }
}
