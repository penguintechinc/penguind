//! `penguin_sdk::Module` implementation for `penguin-module-aa`.
//!
//! # Opt-in PostHog Feature Flag (`penguind.aa`)
//!
//! `penguin-module-aa` is opt-in and defaults OFF. Both [`AaModule::init`] and
//! [`AaModule::dispatch`] check `host.license().feature_enabled("penguind.aa")`
//! and fail loudly with a clear error when the flag is disabled.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock};
use std::time::SystemTime;

use async_trait::async_trait;
use penguin_sdk::{
    CommandResult, CommandSpec, Event, EventType, HealthLevel, HealthReport, HostServices, Module,
    ModuleError, ModuleInfo, ModuleState, SecretError, Status,
};
use tokio::sync::Mutex as AsyncMutex;

use crate::commands;
use crate::core::{
    AA_FEATURE_FLAG, AaAuthMode, AaConfig, AaModes, MODULE_NAME, MODULE_VERSION,
    config_schema_bytes, mask_secret,
};
use crate::edge::auth::EdgeJwtAuthenticator;
use crate::edge::paths::edge_tls_dir;
use crate::edge::tls::{
    EdgeTlsMaterial, build_edge_tls_acceptor_from_material, ensure_edge_tls_material_with_secrets,
};
use crate::edge::ws_server::{EdgeServerHandle, EdgeState, start_edge_server};
use crate::grpc_client::{BEARER_TOKEN_SECRET_KEY, WaddleAiAssistantClient};
use crate::metrics::AaMetrics;

struct Inner {
    host: OnceLock<Arc<dyn HostServices>>,
    config: OnceLock<AaConfig>,
    metrics: OnceLock<AaMetrics>,
    authenticator: OnceLock<Arc<EdgeJwtAuthenticator>>,
    grpc: OnceLock<WaddleAiAssistantClient>,
    modes: RwLock<AaModes>,
    running: AtomicBool,
    tls_material: StdMutex<Option<EdgeTlsMaterial>>,
    active_edge_url: StdMutex<Option<String>>,
    edge_server: AsyncMutex<Option<EdgeServerHandle>>,
    hook_target_dir_override: OnceLock<PathBuf>,
}

impl Inner {
    const UNINITIALISED: &'static str = "aa module used before init";

    fn new() -> Self {
        Self {
            host: OnceLock::new(),
            config: OnceLock::new(),
            metrics: OnceLock::new(),
            authenticator: OnceLock::new(),
            grpc: OnceLock::new(),
            modes: RwLock::new(AaModes::default()),
            running: AtomicBool::new(false),
            tls_material: StdMutex::new(None),
            active_edge_url: StdMutex::new(None),
            edge_server: AsyncMutex::new(None),
            hook_target_dir_override: OnceLock::new(),
        }
    }
}

/// Optional desktop client plane for Agentic Assistant (EA + TPM + DEV).
#[derive(Clone)]
pub struct AaModule {
    inner: Arc<Inner>,
}

impl Default for AaModule {
    fn default() -> Self {
        Self::new()
    }
}

impl AaModule {
    /// Constructs a fresh, un-initialised [`AaModule`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner::new()),
        }
    }

    /// Returns the injected [`HostServices`] handle (panics if called before `init`).
    pub(crate) fn host(&self) -> &Arc<dyn HostServices> {
        self.inner.host.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the validated [`AaConfig`] loaded during `init`.
    pub fn config(&self) -> &AaConfig {
        self.inner.config.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the registered [`AaMetrics`] handle.
    pub(crate) fn metrics(&self) -> &AaMetrics {
        self.inner.metrics.get().expect(Inner::UNINITIALISED)
    }

    /// Returns the active [`EdgeJwtAuthenticator`].
    pub fn authenticator(&self) -> Arc<EdgeJwtAuthenticator> {
        self.inner
            .authenticator
            .get()
            .expect(Inner::UNINITIALISED)
            .clone()
    }

    /// Returns a cloned [`WaddleAiAssistantClient`].
    pub fn grpc_client(&self) -> WaddleAiAssistantClient {
        self.inner.grpc.get().expect(Inner::UNINITIALISED).clone()
    }

    /// Reports whether the module's background WSS edge server is currently running.
    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    /// Returns the current AA modes (`ea`, `tpm`, `dev`).
    pub fn current_modes(&self) -> AaModes {
        *self.inner.modes.read().expect("modes lock poisoned")
    }

    /// Returns the active bound `wss://.../v1/ws` URL while running.
    pub fn active_edge_url(&self) -> Option<String> {
        self.inner
            .active_edge_url
            .lock()
            .expect("edge url lock poisoned")
            .clone()
    }

    /// Returns the local edge CA certificate PEM path once `start` has provisioned TLS.
    pub fn edge_ca_cert_path(&self) -> Option<PathBuf> {
        self.inner
            .tls_material
            .lock()
            .expect("tls material lock poisoned")
            .as_ref()
            .map(|m| m.ca_cert_path.clone())
    }

    /// Reads the stored bearer token from `host.secrets()` and returns a masked hint.
    pub async fn masked_bearer_token(&self) -> String {
        match self.host().secrets().get(BEARER_TOKEN_SECRET_KEY).await {
            Ok(bytes) => {
                let raw = String::from_utf8_lossy(&bytes);
                mask_secret(&raw)
            }
            Err(SecretError::NotFound) | Err(_) => "<unset>".to_string(),
        }
    }

    /// Test-only seam redirecting `hooks install/uninstall/status` to a temporary home directory.
    pub fn set_hook_target_dir_override(&self, dir: PathBuf) {
        let _ = self.inner.hook_target_dir_override.set(dir);
    }

    pub(crate) fn hook_target_dir_override(&self) -> Option<&Path> {
        self.inner
            .hook_target_dir_override
            .get()
            .map(PathBuf::as_path)
    }

    fn require_feature_flag(host: &dyn HostServices) -> Result<(), ModuleError> {
        if host.license().feature_enabled(AA_FEATURE_FLAG) {
            Ok(())
        } else {
            Err(ModuleError::new(format!(
                "Agentic Assistant module is disabled: PostHog feature flag `{AA_FEATURE_FLAG}` is OFF (opt-in required)"
            )))
        }
    }
}

/// Built-in [`penguin_sdk::Factory`] registered under `"aa"` in `penguin-registry`.
pub fn factory() -> Box<dyn Module> {
    Box::new(AaModule::new())
}

#[async_trait]
impl Module for AaModule {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: MODULE_NAME.to_string(),
            version: MODULE_VERSION.to_string(),
            description:
                "Optional Agentic Assistant (EA+TPM+DEV) desktop client plane (WSS+TLS+JWT edge, Code-Mode MCP, LSP, 5-harness hooks)"
                    .to_string(),
            license_feature: AA_FEATURE_FLAG.to_string(),
        }
    }

    async fn init(&self, host: Arc<dyn HostServices>) -> Result<(), ModuleError> {
        Self::require_feature_flag(host.as_ref())?;

        let raw_cfg = host.config();
        let config: AaConfig = if raw_cfg.is_empty() {
            AaConfig::default()
        } else {
            serde_norway::from_slice(&raw_cfg)
                .map_err(|err| ModuleError::new(format!("invalid aa.yaml config: {err}")))?
        };
        config.validate().map_err(ModuleError::new)?;

        let metrics = AaMetrics::register(host.metrics().as_ref())
            .map_err(|err| ModuleError::new(format!("failed registering aa metrics: {err}")))?;

        let authenticator = match config.auth_mode {
            AaAuthMode::Local => EdgeJwtAuthenticator::new_local_eddsa().map_err(|err| {
                ModuleError::new(format!("failed creating edge JWT signer: {err}"))
            })?,
            AaAuthMode::Oidc => EdgeJwtAuthenticator::new_oidc(
                config.issuer_url.clone().unwrap_or_default(),
                config.audience.clone().unwrap_or_default(),
                None,
            )
            .map_err(|err| ModuleError::new(format!("failed creating OIDC verifier: {err}")))?,
        };

        let grpc = WaddleAiAssistantClient::new(&config, host.secrets(), Some(metrics.clone()));

        *self.inner.modes.write().expect("modes lock poisoned") = config.modes;

        self.inner
            .host
            .set(host.clone())
            .map_err(|_| ModuleError::new("aa module init called more than once"))?;
        let _ = self.inner.config.set(config);
        let _ = self.inner.metrics.set(metrics);
        let _ = self.inner.authenticator.set(Arc::new(authenticator));
        let _ = self.inner.grpc.set(grpc);

        host.logger().info(
            "aa module initialised",
            &[("flag", AA_FEATURE_FLAG), ("module", MODULE_NAME)],
        );
        Ok(())
    }

    async fn start(&self) -> Result<(), ModuleError> {
        Self::require_feature_flag(self.host().as_ref())?;

        let mut guard = self.inner.edge_server.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        let cfg = self.config();
        let tls_dir = edge_tls_dir(&self.host().data_dir());
        let material =
            ensure_edge_tls_material_with_secrets(&tls_dir, self.host().secrets().as_ref(), &[])
                .await
                .map_err(|err| ModuleError::new(format!("failed provisioning edge TLS: {err}")))?;
        let acceptor = build_edge_tls_acceptor_from_material(&material)
            .map_err(|err| ModuleError::new(format!("failed building edge TLS acceptor: {err}")))?;

        let state = EdgeState {
            authenticator: self.authenticator(),
            grpc: self.grpc_client(),
            modes: Arc::new(RwLock::new(self.current_modes())),
            metrics: Some(self.metrics().clone()),
        };

        let handle =
            start_edge_server(&cfg.edge_bind_addr, cfg.allow_non_loopback, acceptor, state)
                .await
                .map_err(|err| {
                    ModuleError::new(format!("failed starting AA WSS edge server: {err}"))
                })?;

        let wss_url = handle.wss_url();
        *self
            .inner
            .tls_material
            .lock()
            .expect("tls material lock poisoned") = Some(material);
        *self
            .inner
            .active_edge_url
            .lock()
            .expect("edge url lock poisoned") = Some(wss_url.clone());
        *guard = Some(handle);
        self.inner.running.store(true, Ordering::SeqCst);
        self.metrics().up.set(1.0);

        self.host().logger().info(
            "aa WSS+TLS+JWT edge server started",
            &[("endpoint", &wss_url)],
        );
        self.host().events().publish(Event {
            module: MODULE_NAME.to_string(),
            event_type: EventType::StateChanged,
            message: format!("aa edge listening on {wss_url}"),
            at: SystemTime::now(),
            fields: HashMap::new(),
        });
        Ok(())
    }

    async fn stop(&self) -> Result<(), ModuleError> {
        let mut guard = self.inner.edge_server.lock().await;
        if let Some(handle) = guard.take() {
            handle.shutdown().await;
        }
        self.inner.running.store(false, Ordering::SeqCst);
        *self
            .inner
            .active_edge_url
            .lock()
            .expect("edge url lock poisoned") = None;
        if let Some(metrics) = self.inner.metrics.get() {
            metrics.up.set(0.0);
        }
        if let Some(host) = self.inner.host.get() {
            host.logger().info("aa module stopped", &[]);
            host.events().publish(Event {
                module: MODULE_NAME.to_string(),
                event_type: EventType::StateChanged,
                message: "aa edge stopped".to_string(),
                at: SystemTime::now(),
                fields: HashMap::new(),
            });
        }
        Ok(())
    }

    async fn status(&self) -> Result<Status, ModuleError> {
        let running = self.is_running();
        let mut detail = HashMap::new();
        detail.insert("flag".to_string(), AA_FEATURE_FLAG.to_string());
        if let Some(url) = self.active_edge_url() {
            detail.insert("edge_endpoint".to_string(), url);
        }
        if let Some(cfg) = self.inner.config.get() {
            detail.insert("server_endpoint".to_string(), cfg.server_endpoint.clone());
            detail.insert("auth_mode".to_string(), cfg.auth_mode.as_str().to_string());
        }
        if self.inner.host.get().is_some() {
            detail.insert("bearer_token".to_string(), self.masked_bearer_token().await);
        }
        let modes = self.current_modes();
        detail.insert(
            "modes".to_string(),
            format!("ea={},tpm={},dev={}", modes.ea, modes.tpm, modes.dev),
        );

        Ok(Status {
            state: if running {
                ModuleState::Running
            } else {
                ModuleState::Stopped
            },
            detail,
        })
    }

    async fn health(&self) -> HealthReport {
        if !self.is_running() {
            return HealthReport {
                level: HealthLevel::Unhealthy,
                message: "aa edge server is not running".to_string(),
                checked_at: SystemTime::now(),
            };
        }
        HealthReport {
            level: HealthLevel::Healthy,
            message: format!(
                "aa edge healthy on {}",
                self.active_edge_url().unwrap_or_default()
            ),
            checked_at: SystemTime::now(),
        }
    }

    fn commands(&self) -> Vec<CommandSpec> {
        commands::command_tree()
    }

    async fn dispatch(
        &self,
        path: &[String],
        flags: &HashMap<String, String>,
        args: &[String],
    ) -> Result<CommandResult, ModuleError> {
        let host = self
            .inner
            .host
            .get()
            .ok_or_else(|| ModuleError::new("aa module is not initialised"))?;
        Self::require_feature_flag(host.as_ref())?;
        commands::dispatch(self, path, flags, args).await
    }

    fn config_schema(&self) -> Option<Vec<u8>> {
        Some(config_schema_bytes())
    }
}
