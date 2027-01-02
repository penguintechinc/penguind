//! [`penguin_sdk::Module`] implementation for `penguin-ai-sandbox`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use penguin_sdk::{
    CommandResult, CommandSpec, FlagSpec, FlagType, HealthLevel, HealthReport, HostServices,
    Module, ModuleError, ModuleInfo, ModuleState, SecretError, Status, SystemBroker,
};

use crate::broker::CoreSystemBroker;
use crate::config::{CONFIG_SCHEMA, ModuleConfig, SandboxMode};
use crate::error::AiSandboxError;
#[cfg(any(unix, test))]
use crate::fd_budget::FdBudget;
use crate::flags::{FLAG_DISABLE_AUTO_INSTALL, ResolvedFlags};
use crate::fs_pool::FsPool;
use crate::installer::{
    RuntimeInstallStatus, RuntimeTarget, current_runtime_path, file_sha256, install_agent_wrappers,
    repair_bin_dir, runtime_target_for_config, uninstall_runtime, write_runtime,
};
use crate::ipc::PolicySnapshot;
#[cfg(any(unix, test))]
use crate::ipc::{AuditReceipt, IpcHandler, IpcRequest, IpcResponse};
use crate::local_files::LocalFiles;
use crate::metrics::AiSandboxMetrics;
#[cfg(any(unix, test))]
use crate::plugins::{ManagedMcp, build_mcp_isolation_plan};
use crate::plugins::{PluginManifest, PluginRegistry};
use crate::policy::{
    EffectivePolicy, apply_managed_overlay, check_overlay_for_managed, compile_policy_input,
    compile_unmanaged_policy,
};
#[cfg(any(unix, test))]
use crate::policy::{FsAccess, resolve_fs};
use crate::runtime_check::{RuntimeCheck, compiled_pin_for};
use crate::store::{
    AuditEvent, AuditQueue, CachedPolicyState, SandboxInventory, current_boot_id, inspect_process,
};
#[cfg(any(unix, test))]
use crate::store::{SandboxRecord, validate_audit_event};
use crate::user_proxy::{AUDIT_CHANNEL_CAPACITY, AuthFailures, SandboxEgressProxy};
#[cfg(any(unix, test))]
use crate::user_proxy::{UNAUTHENTICATED_SANDBOX_ID, start_egress_proxy_counting};

/// How long `stop` waits for the background tasks before dropping them.
const TASK_STOP_DEADLINE: Duration = Duration::from_secs(10);
/// How long the automatic install waits after its first failure. The wait
/// doubles from there.
const INSTALL_RETRY: Duration = Duration::from_secs(30);

/// The longest the automatic install waits between attempts.
const INSTALL_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// How long `uninstall` waits for an install that is still writing.
const INSTALL_WAIT: Duration = Duration::from_secs(60);

/// Waits for `tasks`, aborting those still running after `deadline`.
async fn join_within(tasks: Vec<JoinHandle<()>>, deadline: Duration) {
    let end = tokio::time::Instant::now() + deadline;
    for mut task in tasks {
        match tokio::time::timeout_at(end, &mut task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(error = %err, "ai-sandbox background task failed");
            }
            Err(_) => {
                tracing::warn!("ai-sandbox background task did not stop in time");
                task.abort();
            }
        }
    }
}

/// What `setup` installs on this machine.
fn install_target(rt: &ModuleRuntime, cfg: &ModuleConfig) -> Result<RuntimeTarget, AiSandboxError> {
    // A test installs the release its pin names, and never from the network.
    #[cfg(test)]
    if let Some(pin) = rt.runtime.pin() {
        if pin.binary_name == "sentrydarwin" {
            return Ok(RuntimeTarget::MacOs {
                repo: crate::installer::SENTRYDARWIN_REPO,
                commit: crate::installer::SENTRYDARWIN_COMMIT,
                url: cfg
                    .macos_runtime_url
                    .clone()
                    .unwrap_or_else(|| "https://127.0.0.1:1/unused".to_string()),
                sha256: pin.archive_sha256,
                filename: pin.archive_name,
            });
        }
        return Ok(RuntimeTarget::Linux {
            release: pin.release.leak(),
            url: "http://127.0.0.1:1/unused".to_string(),
            sha256: pin.archive_sha256.leak(),
            filename: pin.archive_name,
        });
    }
    #[cfg(not(test))]
    let _ = rt;
    runtime_target_for_config(
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.macos_runtime_url.as_deref(),
        cfg.macos_runtime_sha256.as_deref(),
    )
}

/// Installs the runtime and the agent wrappers, one install at a time. Without
/// `force`, a runtime that verifies is left alone.
async fn install_runtime(
    rt: &ModuleRuntime,
    force: bool,
) -> Result<RuntimeInstallStatus, AiSandboxError> {
    let cfg = rt.config.read().await.clone();
    repair_default_bin_dir(&cfg, &rt.data_dir);
    let bin_dir = bin_dir_of(&cfg, &rt.data_dir);
    let target = install_target(rt, &cfg)?;
    let asset_dir = cfg.runtime_asset_dir.as_deref().map(PathBuf::from);
    let held = Arc::new(Arc::clone(&rt.install_lock).lock_owned().await);
    if !force {
        // The same cached check that health and registrations use.
        let (checked, known) = rt.runtime.assess(false).await;
        if checked.installed {
            install_agent_wrappers(&bin_dir)?;
            return Ok(checked);
        }
        if !known {
            // Nothing says the runtime is bad, so it is not replaced.
            return Err(AiSandboxError::Unavailable(
                checked.note.unwrap_or_default(),
            ));
        }
    }
    let writing = Arc::clone(&held);
    write_runtime(&bin_dir, &target, asset_dir.as_deref(), writing).await?;
    install_agent_wrappers(&bin_dir)?;
    drop(held);
    // What the daemon accepts is what gets reported.
    let checked = rt.runtime.refresh().await;
    if !checked.installed {
        return Err(AiSandboxError::Config(format!(
            "installed runtime {} did not verify: {}",
            checked.version_ref,
            checked.note.unwrap_or_default()
        )));
    }
    Ok(checked)
}

fn next_retry(wait: Duration) -> Duration {
    wait.saturating_mul(2).min(INSTALL_RETRY_MAX)
}

/// What to log when the auto-install kill switch is read as `switch`, after
/// `last` time. Only a change is worth a line.
fn switch_change(last: &mut Option<bool>, switch: Option<bool>) -> Option<&'static str> {
    if std::mem::replace(last, switch) == switch {
        return None;
    }
    Some(match switch {
        Some(false) => "auto-install of the gVisor runtime is on again",
        Some(true) => "auto-install of the gVisor runtime is off: the kill switch is set",
        None => "auto-install of the gVisor runtime waits: the kill switch is not known yet",
    })
}

/// Installs the runtime, trying again until it is there. The caller ends it
/// when the module stops.
async fn auto_install(rt: &ModuleRuntime) {
    let mut wait = rt.install_retry;
    let mut last = Some(false);
    loop {
        // Read each time: the switch may change, or arrive late.
        let switch = rt.host.license().cached_feature(FLAG_DISABLE_AUTO_INSTALL);
        if let Some(line) = switch_change(&mut last, switch) {
            tracing::info!("{line}");
        }
        if switch != Some(false) {
            tokio::time::sleep(rt.install_retry).await;
            continue;
        }
        let Err(err) = install_runtime(rt, false).await else {
            return;
        };
        tracing::warn!(error = %err, ?wait, "auto-install of gVisor runtime failed, will retry");
        tokio::time::sleep(wait).await;
        wait = next_retry(wait);
    }
}

/// How often the runtime is checked again, so that health notices a change
/// without waiting for a registration.
const RUNTIME_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Checks the runtime at once and then periodically, until `cancel`.
async fn watch_runtime(rt: Arc<ModuleRuntime>, cancel: CancellationToken) {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            checked = rt.runtime.check() => {
                if !checked.installed {
                    tracing::warn!(reason = ?checked.note, "gVisor runtime is not verified");
                }
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(RUNTIME_CHECK_INTERVAL) => {}
        }
    }
}

/// How long `stop` spends storing events the proxies had already queued.
const AUDIT_DRAIN_DEADLINE: Duration = Duration::from_secs(5);
/// How long the sink then waits to save the drop count. With the drain, within
/// [`TASK_STOP_DEADLINE`].
const AUDIT_FLUSH_DEADLINE: Duration = Duration::from_secs(2);
const MODULE_NAME: &str = "penguin-ai-sandbox";
const MODULE_VERSION: &str = "0.1.0";
/// Secret written once a managed policy is accepted. Its presence keeps the
/// machine managed even if the policy state file is later removed.
const MANAGED_MARKER_KEY: &str = "managed_marker";
/// Secrets written by the removed direct WaddleAI connection. Either one shows
/// the machine was enrolled, so it stays managed.
const LEGACY_CREDENTIAL_KEYS: [&str; 2] = ["machine_credential", "pending_credential"];

/// Constructs an uninitialized [`AiSandboxModule`] for `penguin-sdk` registries.
pub fn factory() -> Box<dyn Module> {
    Box::new(AiSandboxModule::new())
}

struct ModuleRuntime {
    /// Descriptors the proxies and the IPC server may hold.
    #[cfg(any(unix, test))]
    budget: Arc<FdBudget>,
    /// Lets a test register this process as another user's.
    #[cfg(test)]
    any_pid_owner: std::sync::atomic::AtomicBool,
    config: RwLock<ModuleConfig>,
    /// Raw bytes from the most recently accepted `host.config()`.
    last_config_bytes: Mutex<Vec<u8>>,
    /// Set when a hot-reloaded `host.config()` fails to parse/validate;
    /// last-good config and policy remain live for running sandboxes while new
    /// sandboxes are refused until valid config arrives.
    config_error: Mutex<Option<String>>,
    data_dir: PathBuf,
    state: Mutex<CachedPolicyState>,
    /// Shared with the blocking tasks that do its file I/O.
    audit_queue: Arc<Mutex<AuditQueue>>,
    /// The queue's dropped-event counter, shared with the proxies.
    audit_dropped: Arc<AtomicU64>,
    /// Set when damaged audit metadata left losses uncounted.
    audit_loss_unknown: bool,
    inventory: Mutex<SandboxInventory>,
    plugins: Mutex<PluginRegistry>,
    /// Filesystem work done for IPC peers.
    fs: Arc<FsPool>,
    /// Held while anything writes the runtime.
    install_lock: Arc<Mutex<()>>,
    /// The automatic install's first wait after a failure.
    install_retry: Duration,
    /// Whether the installed runtime is the pinned one.
    runtime: RuntimeCheck,
    /// Test-only runtime pin preserved across `sync_host_config` reloads.
    #[cfg(test)]
    test_pin: Option<crate::runtime_check::Pin>,
    /// The local policy and overlay files.
    local_files: LocalFiles,
    proxies: Mutex<HashMap<String, SandboxEgressProxy>>,
    auth_failures: Arc<AuthFailures>,
    /// Set by `stop`; written and read only while `proxies` is locked, so no
    /// proxy can be added after `stop` has emptied the table.
    stopped: AtomicBool,
    /// Why the IPC server is not serving.
    ipc_error: std::sync::Mutex<Option<String>>,
    /// Set while the IPC server's `accept` is failing and being retried.
    accept_error: std::sync::Mutex<Option<String>>,
    shared_policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: Mutex<Option<mpsc::Sender<AuditEvent>>>,
    metrics: AiSandboxMetrics,
    host: Arc<dyn HostServices>,
    /// True when this machine is governed by a managed policy (monotonic: never
    /// transitions back to `false`).
    managed: AtomicBool,
    /// Set when policy state could not be read; new sandboxes are refused.
    state_error: Option<String>,
}

/// The `penguin-ai-sandbox` system module.
pub struct AiSandboxModule {
    runtime: OnceLock<Arc<ModuleRuntime>>,
    running: AtomicBool,
    cancel: Mutex<Option<CancellationToken>>,
    /// Background tasks `stop` waits for.
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Replaces the compiled-in runtime pin.
    #[cfg(test)]
    test_pin: Option<crate::runtime_check::Pin>,
    /// Replaces the process's descriptor budget.
    #[cfg(test)]
    test_budget: Option<Arc<FdBudget>>,
    #[cfg(test)]
    test_retry: Option<Duration>,
}

impl Default for AiSandboxModule {
    fn default() -> Self {
        Self::new()
    }
}

impl AiSandboxModule {
    /// Creates a new uninitialized [`AiSandboxModule`].
    pub fn new() -> Self {
        Self {
            runtime: OnceLock::new(),
            running: AtomicBool::new(false),
            cancel: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_pin: None,
            #[cfg(test)]
            test_budget: None,
            #[cfg(test)]
            test_retry: None,
        }
    }

    /// Waits for the background tasks of a cancelled run.
    async fn join_tasks(&self) {
        let tasks = std::mem::take(&mut *self.tasks.lock().await);
        join_within(tasks, TASK_STOP_DEADLINE).await;
    }

    fn rt(&self) -> Result<&Arc<ModuleRuntime>, ModuleError> {
        self.runtime
            .get()
            .ok_or_else(|| ModuleError::new("module not initialized"))
    }
}

#[async_trait]
impl Module for AiSandboxModule {
    fn feature_flags(&self) -> &'static [&'static str] {
        crate::flags::ALL_FLAG_KEYS
    }

    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: MODULE_NAME.to_string(),
            version: MODULE_VERSION.to_string(),
            description: "Local gVisor sandbox policy, audit queue, and egress proxy".to_string(),
            license_feature: String::new(),
        }
    }

    async fn init(&self, host: Arc<dyn HostServices>) -> Result<(), ModuleError> {
        let raw_config = host.config();
        let config = ModuleConfig::from_bytes(&raw_config)
            .map_err(|e| ModuleError::new(format!("invalid config: {e}")))?;
        let data_dir = host.data_dir();
        std::fs::create_dir_all(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;

        let (mut state, mut state_error) = match CachedPolicyState::load(&data_dir) {
            Ok(state) => (state, None),
            Err(e) => (
                CachedPolicyState::default(),
                Some(format!("policy state unreadable: {e}")),
            ),
        };
        let marker_present = match host.secrets().get(MANAGED_MARKER_KEY).await {
            Ok(_) => true,
            Err(SecretError::NotFound) => false,
            Err(e) => {
                state_error.get_or_insert(format!("managed marker unreadable: {e}"));
                false
            }
        };
        let mut legacy_credentials = Vec::new();
        for key in LEGACY_CREDENTIAL_KEYS {
            match host.secrets().get(key).await {
                Ok(_) => legacy_credentials.push(key),
                Err(SecretError::NotFound) => {}
                Err(e) => {
                    state_error.get_or_insert(format!("enrollment credential unreadable: {e}"));
                }
            }
        }
        let managed = marker_present
            || state.is_managed()
            || !legacy_credentials.is_empty()
            || config.policy.is_some()
            || config.mode == SandboxMode::Managed;
        if managed && state_error.is_none() {
            // Persist the managed fact before serving; a config policy that is
            // invalid is not stored, so the last good one stays in effect.
            if let Some(input) = config.policy.clone()
                && let Ok(policy) = compile_policy_input(input)
            {
                state.policy = Some(policy);
                state.policy_etag = config.policy_etag.clone();
            }
            state.managed = true;
            state
                .save(&data_dir)
                .map_err(|e| ModuleError::new(e.to_string()))?;
            host.secrets()
                .set(MANAGED_MARKER_KEY, b"1")
                .await
                .map_err(|e| ModuleError::new(format!("failed to store managed marker: {e}")))?;
            // Only now that the marker is stored may the old evidence go.
            for key in legacy_credentials {
                if let Err(e) = host.secrets().delete(key).await {
                    tracing::warn!(key, error = %e, "failed to delete retired credential");
                }
            }
        }
        let mut audit_queue = AuditQueue::load_bounded(
            &data_dir,
            config.audit_queue_capacity,
            config.audit_queue_max_bytes,
        )
        .map_err(|e| ModuleError::new(e.to_string()))?;
        let mut inventory =
            SandboxInventory::load(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;
        // A previous run's sandboxes lost their proxies with that run.
        let recovered = inventory.recover();
        audit_queue.assign_owners(|id| inventory.get(id).and_then(|r| r.owner_uid));
        let ended = inventory.reap(current_boot_id().as_deref(), inspect_process);
        if recovered || !ended.is_empty() {
            inventory
                .save(&data_dir)
                .map_err(|e| ModuleError::new(e.to_string()))?;
        }
        let plugins =
            PluginRegistry::load(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;
        let metrics = AiSandboxMetrics::register(host.metrics().as_ref());

        metrics
            .running_sandboxes
            .set(inventory.running_count() as i64);
        metrics.audit_queue_depth.set(audit_queue.len() as i64);

        let pin = compiled_pin_for(config.macos_runtime_sha256.as_deref());
        #[cfg(test)]
        let pin = self.test_pin.clone().or(pin);
        repair_default_bin_dir(&config, &data_dir);
        let runtime = RuntimeCheck::new(bin_dir_of(&config, &data_dir), None);
        runtime.set_pin(pin).await;

        // Raises the descriptor limit now, before anything is served.
        #[cfg(any(unix, test))]
        let budget = FdBudget::process();
        #[cfg(test)]
        let budget = self.test_budget.clone().unwrap_or(budget);

        let install_retry = INSTALL_RETRY;
        #[cfg(test)]
        let install_retry = self.test_retry.unwrap_or(install_retry);

        let rt = Arc::new(ModuleRuntime {
            install_retry,
            #[cfg(any(unix, test))]
            budget,
            #[cfg(test)]
            any_pid_owner: Default::default(),
            runtime,
            #[cfg(test)]
            test_pin: self.test_pin.clone(),
            config: RwLock::new(config),
            last_config_bytes: Mutex::new(raw_config),
            config_error: Mutex::new(None),
            data_dir,
            state: Mutex::new(state),
            audit_dropped: audit_queue.drop_counter(),
            audit_loss_unknown: audit_queue.loss_unknown(),
            audit_queue: Arc::new(Mutex::new(audit_queue)),
            inventory: Mutex::new(inventory),
            plugins: Mutex::new(plugins),
            proxies: Mutex::new(HashMap::new()),
            fs: Arc::new(FsPool::standard()),
            install_lock: Arc::default(),
            local_files: LocalFiles::default(),
            auth_failures: Arc::default(),
            stopped: AtomicBool::new(false),
            ipc_error: std::sync::Mutex::new(None),
            accept_error: std::sync::Mutex::new(None),
            shared_policy: Arc::new(RwLock::new(EffectivePolicy::default())),
            audit_tx: Mutex::new(None),
            metrics,
            host,
            managed: AtomicBool::new(managed),
            state_error,
        });
        let snap = build_policy_snapshot(&rt).await;
        *rt.shared_policy.write().await = snap.policy;
        let _ = self.runtime.set(rt);
        Ok(())
    }

    async fn start(&self) -> Result<(), ModuleError> {
        let rt = Arc::clone(self.rt()?);
        let cancel = CancellationToken::new();
        {
            let mut guard = self.cancel.lock().await;
            if let Some(old) = guard.take() {
                old.cancel();
                self.join_tasks().await;
            }
            *guard = Some(cancel.clone());
        }
        self.running.store(true, Ordering::SeqCst);
        rt.metrics.up.set(1);

        // Start audit-event sink that persists proxy audit events into AuditQueue.
        let (tx, rx) = mpsc::channel::<AuditEvent>(AUDIT_CHANNEL_CAPACITY);
        *rt.audit_tx.lock().await = Some(tx);
        let audit_rt = Arc::clone(&rt);
        let audit_cancel = cancel.clone();
        let sink = tokio::spawn(async move {
            sink_audit(&audit_rt, rx, audit_cancel).await;
        });
        self.tasks.lock().await.push(sink);

        let cfg_snapshot = rt.config.read().await.clone();
        if cfg_snapshot.auto_install_runtime {
            let install_rt = Arc::clone(&rt);
            let install_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = install_cancel.cancelled() => {}
                    _ = auto_install(&install_rt) => {}
                }
            });
            self.tasks.lock().await.push(task);
        }

        let watch = tokio::spawn(watch_runtime(Arc::clone(&rt), cancel.clone()));
        self.tasks.lock().await.push(watch);

        rt.stopped.store(false, Ordering::SeqCst);
        let refresh = tokio::spawn(refresh_policy(Arc::clone(&rt), cancel.clone()));
        self.tasks.lock().await.push(refresh);

        // Start local UDS IPC server if on Unix, enforcing kernel peer UID.
        // It is bound before `start` returns, so a failure shows in health.
        #[cfg(unix)]
        {
            set_ipc_error(&rt, None);
            match bind_ipc_socket(&cfg_snapshot) {
                Ok(mut server) => {
                    server.limit_descriptors(Arc::clone(&rt.budget));
                    let ipc_rt = Arc::clone(&rt);
                    let ipc_cancel = cancel.clone();
                    let task = tokio::spawn(async move {
                        let handler = Arc::new(RuntimeIpcHandler {
                            rt: Arc::clone(&ipc_rt),
                        });
                        if let Err(err) = server.serve(handler, ipc_cancel).await {
                            tracing::error!(error = %err, "ai-sandbox IPC server exited");
                            set_ipc_error(&ipc_rt, Some(err.to_string()));
                        }
                    });
                    self.tasks.lock().await.push(task);
                }
                Err(err) => {
                    tracing::error!(error = %err, "ai-sandbox IPC server did not start");
                    set_ipc_error(&rt, Some(err.to_string()));
                }
            }
        }

        Ok(())
    }

    async fn stop(&self) -> Result<(), ModuleError> {
        let mut guard = self.cancel.lock().await;
        if let Some(cancel) = guard.take() {
            cancel.cancel();
        }
        self.running.store(false, Ordering::SeqCst);
        let mut saved = Ok(());
        if let Some(rt) = self.runtime.get() {
            rt.metrics.up.set(0);
            *rt.audit_tx.lock().await = None;
            let mut proxies = rt.proxies.lock().await;
            rt.stopped.store(true, Ordering::SeqCst);
            for (_, proxy) in proxies.drain() {
                proxy.stop();
            }
            // Their egress is gone; only their owners can confirm they ended.
            let mut inv = rt.inventory.lock().await;
            if inv.recover() {
                saved = inv.save(&rt.data_dir);
            }
        }
        self.join_tasks().await;
        saved.map_err(|e| ModuleError::new(e.to_string()))
    }

    async fn status(&self) -> Result<Status, ModuleError> {
        let rt = self.rt()?;
        // Built before the locks below: it takes the same ones.
        let snap = build_policy_snapshot(rt).await;
        let cfg = rt.config.read().await.clone();
        // Read and release the queue first: it may be waiting on the disk.
        let depth = rt.audit_queue.lock().await.len();
        let dropped = rt.audit_dropped.load(Ordering::Relaxed);
        let st = rt.state.lock().await;
        let inv = rt.inventory.lock().await;
        let mut detail = HashMap::new();
        let rt_status = rt.runtime.last();
        let flags = current_flags(rt);
        detail.insert("managed".to_string(), snap.managed.to_string());
        if let Some(reason) = snap.deny_reason {
            detail.insert("deny_reason".to_string(), reason);
        }
        detail.insert(
            "plugins_enabled".to_string(),
            (cfg.plugins_enabled && flags.plugins).to_string(),
        );
        let plugin_warnings = rt.plugins.lock().await.warnings();
        if !plugin_warnings.is_empty() {
            detail.insert("plugin_warnings".to_string(), plugin_warnings.join("; "));
        }
        detail.insert(
            "mcp_isolation_mode".to_string(),
            format!("{:?}", cfg.mcp_isolation_mode).to_lowercase(),
        );
        detail.insert(
            "gvisor_installed".to_string(),
            rt_status.installed.to_string(),
        );
        detail.insert("gvisor_binary".to_string(), rt_status.binary_name);
        detail.insert("gvisor_path".to_string(), rt_status.binary_path);
        if let Some(note) = rt_status.note {
            detail.insert("gvisor_note".to_string(), note);
        }
        detail.insert(
            "running_sandboxes".to_string(),
            inv.running_count().to_string(),
        );
        detail.insert("audit_queue_depth".to_string(), depth.to_string());
        detail.insert("audit_dropped".to_string(), dropped.to_string());
        if snap.managed {
            detail.insert(
                "plugin_harnesses".to_string(),
                "ignored: install provenance is not recorded".to_string(),
            );
        }
        let auth_failures = rt.auth_failures.total();
        detail.insert("proxy_auth_failures".to_string(), auth_failures.to_string());
        detail.insert(
            "proxy_peers_refused".to_string(),
            rt.auth_failures.peers_refused().to_string(),
        );
        if rt.audit_loss_unknown {
            detail.insert("audit_loss_unknown".to_string(), "true".to_string());
        }
        if let Some(etag) = cfg.policy_etag.as_ref().or(st.policy_etag.as_ref()) {
            detail.insert("applied_policy_etag".to_string(), etag.clone());
        }

        let state = if !self.running.load(Ordering::SeqCst) {
            ModuleState::Stopped
        } else {
            ModuleState::Running
        };

        Ok(Status { state, detail })
    }

    async fn health(&self) -> HealthReport {
        let Some(rt) = self.runtime.get() else {
            return HealthReport {
                level: HealthLevel::Unhealthy,
                message: "not initialized".to_string(),
                checked_at: SystemTime::now(),
            };
        };
        if !self.running.load(Ordering::SeqCst) {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: "module stopped; egress enforcement inactive".to_string(),
                checked_at: SystemTime::now(),
            };
        }
        let ipc_error = rt
            .ipc_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(err) = ipc_error {
            return HealthReport {
                level: HealthLevel::Unhealthy,
                message: format!("IPC server not serving: {err}"),
                checked_at: SystemTime::now(),
            };
        }
        // Degraded, not unhealthy: the server retries by itself, and a restart
        // would take down every sandbox's proxy.
        let accept_error = rt
            .accept_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(err) = accept_error {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: format!("IPC server not accepting: {err}"),
                checked_at: SystemTime::now(),
            };
        }
        let stuck = rt.fs.stuck() + rt.local_files.stuck();
        if stuck > 0 {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: format!(
                    "{stuck} filesystem checks are stuck, likely on a hung mount; \
                     their requests are refused"
                ),
                checked_at: SystemTime::now(),
            };
        }
        let snap = build_policy_snapshot(rt).await;
        if let Some(reason) = snap.deny_reason {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: reason,
                checked_at: SystemTime::now(),
            };
        }
        if rt.audit_loss_unknown {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: "audit metadata was corrupt: an unknown number of events was lost"
                    .to_string(),
                checked_at: SystemTime::now(),
            };
        }
        let rt_status = rt.runtime.last();
        if !rt_status.installed {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: rt_status.note.unwrap_or_else(|| {
                    format!("gVisor runtime {} not installed", rt_status.binary_name)
                }),
                checked_at: SystemTime::now(),
            };
        }
        HealthReport {
            level: HealthLevel::Healthy,
            message: if snap.managed {
                "managed".to_string()
            } else {
                "unmanaged".to_string()
            },
            checked_at: SystemTime::now(),
        }
    }

    fn commands(&self) -> Vec<CommandSpec> {
        vec![
            CommandSpec {
                name: "status".to_string(),
                use_line: "status".to_string(),
                short: "Show policy and sandbox status".to_string(),
                ..Default::default()
            },
            CommandSpec {
                name: "policy".to_string(),
                use_line: "policy <show|check>".to_string(),
                short: "Inspect effective policy or validate local overlays".to_string(),
                subcommands: vec![
                    CommandSpec {
                        name: "show".to_string(),
                        use_line: "show".to_string(),
                        short: "Print the effective sandbox policy as JSON".to_string(),
                        ..Default::default()
                    },
                    CommandSpec {
                        name: "check".to_string(),
                        use_line: "check".to_string(),
                        short: "Check configured local overlays for managed-mode violations"
                            .to_string(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CommandSpec {
                name: "list".to_string(),
                use_line: "list".to_string(),
                short: "List tracked sandboxes on this machine".to_string(),
                ..Default::default()
            },
            CommandSpec {
                name: "stop".to_string(),
                use_line: "stop <sandbox_id>".to_string(),
                short: "Request stop for a running sandbox".to_string(),
                min_args: 1,
                max_args: 1,
                ..Default::default()
            },
            CommandSpec {
                name: "setup".to_string(),
                use_line: "setup [--force]".to_string(),
                short: "Download, SHA256-verify, and install pinned gVisor (runsc) and wrappers"
                    .to_string(),
                flags: vec![FlagSpec {
                    name: "force".to_string(),
                    shorthand: "f".to_string(),
                    usage: "Reinstall even if runsc is already present".to_string(),
                    flag_type: FlagType::Bool,
                    ..Default::default()
                }],
                ..Default::default()
            },
            CommandSpec {
                name: "uninstall".to_string(),
                use_line: "uninstall".to_string(),
                short: "Remove installed gVisor binaries and wrappers".to_string(),
                ..Default::default()
            },
            CommandSpec {
                name: "plugin".to_string(),
                use_line: "plugin <list|install|enable|disable|remove>".to_string(),
                short: "Manage gshell plugins (MCP servers, dynamic harnesses, overlays)"
                    .to_string(),
                subcommands: vec![
                    CommandSpec {
                        name: "list".to_string(),
                        use_line: "list".to_string(),
                        short: "List installed plugins".to_string(),
                        ..Default::default()
                    },
                    CommandSpec {
                        name: "install".to_string(),
                        use_line: "install <manifest.json>".to_string(),
                        short: "Install a plugin from a .gshell-plugin/plugin.json file"
                            .to_string(),
                        min_args: 1,
                        max_args: 1,
                        ..Default::default()
                    },
                    CommandSpec {
                        name: "enable".to_string(),
                        use_line: "enable <name>".to_string(),
                        short: "Enable an installed plugin".to_string(),
                        min_args: 1,
                        max_args: 1,
                        ..Default::default()
                    },
                    CommandSpec {
                        name: "disable".to_string(),
                        use_line: "disable <name>".to_string(),
                        short: "Disable an installed plugin".to_string(),
                        min_args: 1,
                        max_args: 1,
                        ..Default::default()
                    },
                    CommandSpec {
                        name: "remove".to_string(),
                        use_line: "remove <name>".to_string(),
                        short: "Remove an installed plugin".to_string(),
                        min_args: 1,
                        max_args: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CommandSpec {
                name: "harness".to_string(),
                use_line: "harness list".to_string(),
                short: "List built-in and plugin-supplied agent harnesses".to_string(),
                subcommands: vec![CommandSpec {
                    name: "list".to_string(),
                    use_line: "list".to_string(),
                    short: "List available agent harnesses".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            CommandSpec {
                name: "flags".to_string(),
                use_line: "flags".to_string(),
                short: "Show effective hub-api feature flags and module controls".to_string(),
                ..Default::default()
            },
            CommandSpec {
                name: "broker".to_string(),
                use_line: "broker capabilities".to_string(),
                short: "Inspect host system capabilities brokered by penguind core".to_string(),
                subcommands: vec![CommandSpec {
                    name: "capabilities".to_string(),
                    use_line: "capabilities".to_string(),
                    short: "List brokered system capabilities".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ]
    }

    async fn dispatch(
        &self,
        path: &[String],
        flags: &HashMap<String, String>,
        args: &[String],
    ) -> Result<CommandResult, ModuleError> {
        let rt = self.rt()?;
        let cmd = path.first().map(String::as_str).unwrap_or("");
        match cmd {
            "status" => {
                let st = self.status().await?;
                let json = serde_json::to_vec_pretty(&st.detail)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(CommandResult {
                    output: format!("state={:?} detail={:?}\n", st.state, st.detail),
                    json,
                    exit_code: 0,
                })
            }
            "policy" => {
                let sub = path.get(1).map(String::as_str).unwrap_or("show");
                match sub {
                    "show" => {
                        let snap = build_policy_snapshot(rt).await;
                        let json = serde_json::to_vec_pretty(&snap)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        let text = String::from_utf8_lossy(&json).to_string();
                        Ok(CommandResult {
                            output: format!("{text}\n"),
                            json,
                            exit_code: 0,
                        })
                    }
                    "check" => {
                        let mut issues = Vec::new();
                        let paths = rt.config.read().await.local_overlays.clone();
                        let contents = rt.local_files.read(paths.clone()).await;
                        for (path_str, content) in paths.iter().zip(contents) {
                            match content {
                                Ok(raw) => {
                                    for v in check_overlay_for_managed(&raw) {
                                        issues.push(format!("{path_str}: {v}"));
                                    }
                                }
                                Err(e) => issues.push(format!("{path_str}: unreadable ({e})")),
                            }
                        }
                        let exit_code = i32::from(!issues.is_empty());
                        let output = if issues.is_empty() {
                            "all overlays compatible with managed mode\n".to_string()
                        } else {
                            format!("{}\n", issues.join("\n"))
                        };
                        let json = serde_json::to_vec(&serde_json::json!({ "issues": issues }))
                            .unwrap_or_default();
                        Ok(CommandResult {
                            output,
                            json,
                            exit_code,
                        })
                    }
                    other => Err(ModuleError::new(format!("unknown command: policy {other}"))),
                }
            }
            "list" => {
                let inv = rt.inventory.lock().await;
                let items = inv.list();
                let json = serde_json::to_vec_pretty(&items)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(CommandResult {
                    output: format!("sandboxes: {}\n", items.len()),
                    json,
                    exit_code: 0,
                })
            }
            "stop" => {
                let id = args
                    .first()
                    .ok_or_else(|| ModuleError::new("sandbox_id required"))?;
                if !crate::policy::validate_sandbox_id(id) {
                    return Err(ModuleError::new("invalid sandbox_id"));
                }
                // Close the sandbox's proxy and its tunnels at once. The record
                // moves to "stopping" and stays there until the owner confirms
                // the end; process termination is launcher work.
                let ok = {
                    let mut inv = rt.inventory.lock().await;
                    let ok = inv.begin_stop(id);
                    if ok {
                        inv.save(&rt.data_dir)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                    }
                    ok
                };
                if ok {
                    let mut proxies = rt.proxies.lock().await;
                    if let Some(proxy) = proxies.remove(id) {
                        proxy.stop();
                    }
                }
                Ok(CommandResult {
                    output: if ok {
                        format!("stopping {id}; end not yet confirmed\n")
                    } else {
                        format!("sandbox {id} is not running\n")
                    },
                    json: Vec::new(),
                    exit_code: i32::from(!ok),
                })
            }
            "setup" => {
                let force = flags.get("force").is_some_and(|v| v == "true" || v == "1");
                let status = install_runtime(rt, force)
                    .await
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                let json = serde_json::to_vec_pretty(&status).unwrap_or_default();
                Ok(CommandResult {
                    output: format!(
                        "installed {} ({}) at {}\n",
                        status.binary_name, status.version_ref, status.binary_path
                    ),
                    json,
                    exit_code: 0,
                })
            }
            "uninstall" => {
                // Ending managed mode is an administrator action. Dispatch
                // carries no caller identity, so a managed machine refuses
                // uninstall outright rather than trusting any daemon-group
                // member. Lifting this needs the SDK to pass the peer uid.
                // Unreadable state may be hiding a managed machine.
                if rt.managed.load(Ordering::SeqCst) || rt.state_error.is_some() {
                    return Err(ModuleError::new(
                        "uninstall is refused on a managed machine: an administrator must \
                         remove the managed policy first (dispatch has no caller identity)",
                    ));
                }
                // The lock first: it keeps the automatic install out, and a
                // busy one then ends this with the module untouched.
                let Ok(_installing) =
                    tokio::time::timeout(INSTALL_WAIT, rt.install_lock.lock()).await
                else {
                    return Err(ModuleError::new(
                        "an install is still writing the runtime; try uninstall again",
                    ));
                };
                // Removed while the module still runs, so that a failure does
                // not cost the sandboxes their proxies.
                let cfg = rt.config.read().await.clone();
                let removed = remove_runtime(&cfg, &rt.data_dir);
                if removed.is_ok() {
                    let _ = self.stop().await;
                }
                rt.runtime.check().await;
                removed?;
                Ok(CommandResult {
                    output: "uninstalled gVisor runtime and wrappers\n".to_string(),
                    json: Vec::new(),
                    exit_code: 0,
                })
            }
            "plugin" => {
                let sub = path.get(1).map(String::as_str).unwrap_or("list");
                let flags = current_flags(rt);
                let cfg = rt.config.read().await.clone();
                let plugins_allowed = cfg.plugins_enabled && flags.plugins;
                match sub {
                    "list" => {
                        let reg = rt.plugins.lock().await;
                        let items = reg.list();
                        let json = serde_json::to_vec_pretty(&items)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        Ok(CommandResult {
                            output: format!("plugins: {}\n", items.len()),
                            json,
                            exit_code: 0,
                        })
                    }
                    "install" => {
                        if !plugins_allowed {
                            return Err(ModuleError::new(
                                "plugins are disabled by hub-api config or feature flag",
                            ));
                        }
                        let manifest_path = args
                            .first()
                            .ok_or_else(|| ModuleError::new("plugin manifest path required"))?;
                        let raw = std::fs::read_to_string(manifest_path)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        let manifest: PluginManifest = serde_json::from_str(&raw)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        let snap = build_policy_snapshot(rt).await;
                        if !managed_allows(&snap, &snap.policy.plugins, &manifest.name) {
                            return Err(ModuleError::new(format!(
                                "plugin '{}' is not allowed by the managed policy",
                                manifest.name
                            )));
                        }
                        if let Some(allowlist) = &cfg.allowed_plugins
                            && !allowlist.iter().any(|a| a == &manifest.name)
                        {
                            return Err(ModuleError::new(format!(
                                "plugin '{}' is not in hub-api allowed_plugins",
                                manifest.name
                            )));
                        }
                        let sha = file_sha256(std::path::Path::new(manifest_path))
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        let name = manifest.name.clone();
                        let mut reg = rt.plugins.lock().await;
                        reg.install(manifest, sha, std::env::consts::OS, std::env::consts::ARCH)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        reg.save(&rt.data_dir)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        Ok(CommandResult {
                            output: format!("installed plugin {name}\n"),
                            json: Vec::new(),
                            exit_code: 0,
                        })
                    }
                    "enable" | "disable" => {
                        let name = args
                            .first()
                            .ok_or_else(|| ModuleError::new("plugin name required"))?;
                        let enable = sub == "enable";
                        if enable && !plugins_allowed {
                            return Err(ModuleError::new(
                                "plugins are disabled by hub-api config or feature flag",
                            ));
                        }
                        if enable
                            && let Some(allowlist) = &cfg.allowed_plugins
                            && !allowlist.iter().any(|a| a == name)
                        {
                            return Err(ModuleError::new(format!(
                                "plugin '{name}' is not in hub-api allowed_plugins"
                            )));
                        }
                        if enable {
                            let snap = build_policy_snapshot(rt).await;
                            if !managed_allows(&snap, &snap.policy.plugins, name) {
                                return Err(ModuleError::new(format!(
                                    "plugin '{name}' is not allowed by the managed policy"
                                )));
                            }
                        }
                        let mut reg = rt.plugins.lock().await;
                        let ok = reg
                            .set_enabled(name, enable)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        if ok {
                            reg.save(&rt.data_dir)
                                .map_err(|e| ModuleError::new(e.to_string()))?;
                        }
                        Ok(CommandResult {
                            output: if ok {
                                format!("plugin {name} {}d\n", sub)
                            } else {
                                format!("plugin {name} not found\n")
                            },
                            json: Vec::new(),
                            exit_code: i32::from(!ok),
                        })
                    }
                    "remove" => {
                        let name = args
                            .first()
                            .ok_or_else(|| ModuleError::new("plugin name required"))?;
                        let mut reg = rt.plugins.lock().await;
                        let ok = reg.remove(name);
                        if ok {
                            reg.save(&rt.data_dir)
                                .map_err(|e| ModuleError::new(e.to_string()))?;
                        }
                        Ok(CommandResult {
                            output: if ok {
                                format!("removed plugin {name}\n")
                            } else {
                                format!("plugin {name} not found\n")
                            },
                            json: Vec::new(),
                            exit_code: i32::from(!ok),
                        })
                    }
                    other => Err(ModuleError::new(format!("unknown command: plugin {other}"))),
                }
            }
            "harness" => {
                let sub = path.get(1).map(String::as_str).unwrap_or("list");
                let flags = current_flags(rt);
                let cfg = rt.config.read().await.clone();
                match sub {
                    "list" => {
                        let snap = build_policy_snapshot(rt).await;
                        let reg = rt.plugins.lock().await;
                        // A managed machine runs no harness whose origin
                        // cannot be verified, and none can be yet.
                        let base = if cfg.plugins_enabled && flags.plugins && !snap.managed {
                            reg.build_harness_registry(|plugin| {
                                managed_allows(&snap, &snap.policy.plugins, plugin)
                                    && cfg
                                        .allowed_plugins
                                        .as_ref()
                                        .is_none_or(|l| l.iter().any(|a| a == plugin))
                            })
                        } else {
                            crate::plugins::HarnessRegistry::with_builtins()
                        };
                        let harnesses: Vec<_> = base
                            .list()
                            .into_iter()
                            .filter(|h| !cfg.disabled_harnesses.contains(&h.name))
                            .filter(|h| managed_allows(&snap, &snap.policy.harnesses, &h.name))
                            .collect();
                        let json = serde_json::to_vec_pretty(&harnesses)
                            .map_err(|e| ModuleError::new(e.to_string()))?;
                        Ok(CommandResult {
                            output: format!("harnesses: {}\n", harnesses.len()),
                            json,
                            exit_code: 0,
                        })
                    }
                    other => Err(ModuleError::new(format!(
                        "unknown command: harness {other}"
                    ))),
                }
            }
            "flags" => {
                let flags = current_flags(rt);
                let cfg = rt.config.read().await.clone();
                let payload = serde_json::json!({
                    "flags": flags,
                    "kill_switches": flags.as_map(),
                    "hub_config": {
                        "plugins_enabled": cfg.plugins_enabled,
                        "allowed_plugins": cfg.allowed_plugins,
                        "disabled_harnesses": cfg.disabled_harnesses,
                        "mcp_isolation_mode": cfg.mcp_isolation_mode,
                        "auto_install_runtime": cfg.auto_install_runtime,
                    }
                });
                let json = serde_json::to_vec_pretty(&payload)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(CommandResult {
                    output: format!("{}\n", String::from_utf8_lossy(&json)),
                    json,
                    exit_code: 0,
                })
            }
            "broker" => {
                let snap = build_policy_snapshot(rt).await;
                let macos_pinned = {
                    let cfg = rt.config.read().await;
                    cfg.macos_runtime_sha256.is_some() && cfg.macos_runtime_url.is_some()
                };
                let broker =
                    CoreSystemBroker::with_default_grants_and_pin(snap.policy, macos_pinned);
                let caps = broker.capabilities();
                let json = serde_json::to_vec_pretty(&caps)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(CommandResult {
                    output: format!("capabilities: {}\n", caps.len()),
                    json,
                    exit_code: 0,
                })
            }
            other => Err(ModuleError::new(format!("unknown command: {other}"))),
        }
    }

    fn config_schema(&self) -> Option<Vec<u8>> {
        Some(CONFIG_SCHEMA.to_vec())
    }
}

/// Sandboxes one user may have that are not yet stopped.
#[cfg(any(unix, test))]
const MAX_SANDBOXES_PER_UID: usize = 64;
/// How often the policy of live proxies is rebuilt, so that tightening it does
/// not depend on a sandbox polling.
const POLICY_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// The home directory of `uid` according to the system, never one the client
/// claims. Blocks (NSS lookups): call from `FsPool`.
#[cfg(unix)]
fn home_of(uid: u32) -> Option<String> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    user.dir.to_str().map(str::to_string)
}

#[cfg(all(test, not(unix)))]
fn home_of(_uid: u32) -> Option<String> {
    Some("/home/penguin-test-nohome".to_string())
}

#[cfg(any(unix, test))]
/// Whether `uid` may register `sandbox_id` now.
fn may_register(inv: &SandboxInventory, sandbox_id: &str, uid: u32) -> Result<(), String> {
    // A stop request still owed to another user's sandbox keeps the id too.
    if inv
        .get(sandbox_id)
        .is_some_and(|r| r.state != "stopped" || (r.pending_stop && r.owner_uid != Some(uid)))
    {
        return Err("sandbox id is already registered and not stopped".to_string());
    }
    if inv.active_count(uid) >= MAX_SANDBOXES_PER_UID {
        return Err(format!(
            "this user already has {MAX_SANDBOXES_PER_UID} sandboxes not yet stopped"
        ));
    }
    Ok(())
}

/// Marks stopped the sandboxes proven to have ended and closes their proxies.
async fn reap_ended(rt: &ModuleRuntime) {
    let mut proxies = rt.proxies.lock().await;
    let mut inv = rt.inventory.lock().await;
    let ended = inv.reap(current_boot_id().as_deref(), inspect_process);
    if ended.is_empty() {
        return;
    }
    for id in &ended {
        tracing::info!(sandbox_id = %id, "sandbox ended without reporting; marked stopped");
        if let Some(proxy) = proxies.remove(id) {
            proxy.stop();
        }
    }
    if let Err(err) = inv.save(&rt.data_dir) {
        tracing::warn!(error = %err, "failed to persist sandbox records");
    }
    rt.metrics.running_sandboxes.set(inv.running_count() as i64);
}

/// Re-reads `host.config()` and hot-reloads valid changes without dropping
/// managed mode or disrupting running sandboxes.
///
/// On parse/validation failure, keeps the last-good config and policy covering
/// running sandboxes and sets `config_error` so new sandboxes are refused until
/// valid config arrives.
async fn sync_host_config(rt: &ModuleRuntime) {
    let raw = rt.host.config();
    let mut last = rt.last_config_bytes.lock().await;
    if *last == raw && rt.config_error.lock().await.is_none() {
        return;
    }
    match ModuleConfig::from_bytes(&raw) {
        Ok(new_cfg) => {
            let becomes_managed = new_cfg.policy.is_some() || new_cfg.mode == SandboxMode::Managed;
            let already_managed = rt.managed.load(Ordering::SeqCst);
            let now_managed = already_managed || becomes_managed;
            if becomes_managed && !already_managed {
                if let Err(e) = rt.host.secrets().set(MANAGED_MARKER_KEY, b"1").await {
                    *rt.config_error.lock().await =
                        Some(format!("failed to store managed marker: {e}"));
                    return;
                }
                rt.managed.store(true, Ordering::SeqCst);
            }
            if now_managed && rt.state_error.is_none() {
                let mut st = rt.state.lock().await;
                if let Some(input) = new_cfg.policy.clone()
                    && let Ok(policy) = compile_policy_input(input)
                {
                    st.policy = Some(policy);
                    st.policy_etag = new_cfg.policy_etag.clone();
                }
                st.managed = true;
                if let Err(e) = st.save(&rt.data_dir) {
                    *rt.config_error.lock().await =
                        Some(format!("failed to persist managed policy state: {e}"));
                    return;
                }
            }
            let new_pin = compiled_pin_for(new_cfg.macos_runtime_sha256.as_deref());
            #[cfg(test)]
            let new_pin = rt.test_pin.clone().or(new_pin);
            *rt.config.write().await = new_cfg;
            *rt.config_error.lock().await = None;
            *last = raw;
            drop(last);
            rt.runtime.set_pin(new_pin).await;
            let snap = build_policy_snapshot(rt).await;
            *rt.shared_policy.write().await = snap.policy;
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "reloaded module config invalid; keeping last-good policy for running sandboxes"
            );
            *rt.config_error.lock().await = Some(format!("reloaded config invalid: {e}"));
        }
    }
}

/// Keeps the live proxies' policy current until `cancel`.
async fn refresh_policy(rt: Arc<ModuleRuntime>, cancel: CancellationToken) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(POLICY_REFRESH_INTERVAL) => {}
        }
        reap_ended(&rt).await;
        sync_host_config(&rt).await;
        // Also with no proxy, so that a broken file's grace runs from when it
        // broke and not from when a sandbox next starts.
        let snapshot = build_policy_snapshot(&rt).await;
        *rt.shared_policy.write().await = snapshot.policy;
    }
}

#[cfg(unix)]
fn set_ipc_error(rt: &ModuleRuntime, error: Option<String>) {
    *rt.ipc_error.lock().unwrap_or_else(PoisonError::into_inner) = error;
}

/// Binds the IPC socket the configuration names, or the platform default.
#[cfg(unix)]
fn bind_ipc_socket(config: &ModuleConfig) -> Result<crate::ipc::IpcServer, AiSandboxError> {
    let euid = nix::unistd::geteuid().as_raw();
    let allowed = crate::ipc::effective_allowlist(&config.allowed_uids, euid);
    let path = match &config.user_socket_path {
        Some(path) => PathBuf::from(path),
        None => {
            let dir = crate::ipc::default_socket_dir(
                std::env::var("RUNTIME_DIRECTORY").ok().as_deref(),
                std::env::var("XDG_RUNTIME_DIR").ok().as_deref(),
                euid,
                config.allowed_uids.is_empty(),
            );
            crate::ipc::prepare_socket_dir(&dir)?;
            dir.join("ai-sandbox.sock")
        }
    };
    crate::ipc::bind_ipc(&path, allowed, config.socket_gid)
}

#[cfg(any(unix, test))]
struct RuntimeIpcHandler {
    rt: Arc<ModuleRuntime>,
}

#[cfg(any(unix, test))]
#[async_trait]
impl IpcHandler for RuntimeIpcHandler {
    fn accept_state(&self, error: Option<String>) {
        *self
            .rt
            .accept_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }

    async fn handle(&self, peer_uid: u32, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Ping => {
                let active_sandboxes = self.rt.inventory.lock().await.active_count(peer_uid);
                let cfg_etag = self.rt.config.read().await.policy_etag.clone();
                let st_etag = self.rt.state.lock().await.policy_etag.clone();
                IpcResponse::Pong {
                    version: MODULE_VERSION.to_string(),
                    pid: std::process::id(),
                    active_sandboxes,
                    managed: self.rt.managed.load(Ordering::SeqCst),
                    runtime_installed: self.rt.runtime.last().installed,
                    policy_etag: cfg_etag.or(st_etag),
                }
            }
            IpcRequest::GetPolicy | IpcRequest::ReloadPolicy => {
                sync_host_config(&self.rt).await;
                let mut snapshot = build_policy_snapshot(&self.rt).await;
                *self.rt.shared_policy.write().await = snapshot.policy.clone();
                {
                    let inv = self.rt.inventory.lock().await;
                    snapshot
                        .stop_sandbox_ids
                        .retain(|id| inv.is_owned_by(id, peer_uid));
                }
                IpcResponse::Policy {
                    snapshot: Box::new(snapshot),
                }
            }
            IpcRequest::ListSandboxes => {
                reap_ended(&self.rt).await;
                let sandboxes = self.rt.inventory.lock().await.list_for_uid(peer_uid);
                IpcResponse::SandboxList { sandboxes }
            }
            IpcRequest::StopSandbox { sandbox_id } => {
                if !crate::policy::validate_sandbox_id(&sandbox_id) {
                    return IpcResponse::Error {
                        message: "invalid sandbox_id".to_string(),
                    };
                }
                let mut proxies = self.rt.proxies.lock().await;
                let mut inv = self.rt.inventory.lock().await;
                if !inv.is_owned_by(&sandbox_id, peer_uid) {
                    return IpcResponse::Error {
                        message: "sandbox is not owned by this peer".to_string(),
                    };
                }
                if !inv.begin_stop(&sandbox_id) {
                    if let Some(proxy) = proxies.remove(&sandbox_id) {
                        proxy.stop();
                    }
                    return IpcResponse::Error {
                        message: format!("sandbox {sandbox_id} is not running"),
                    };
                }
                if let Err(e) = inv.save(&self.rt.data_dir) {
                    return IpcResponse::Error {
                        message: format!("failed to persist sandbox record: {e}"),
                    };
                }
                if let Some(proxy) = proxies.remove(&sandbox_id) {
                    proxy.stop();
                }
                self.rt
                    .metrics
                    .running_sandboxes
                    .set(inv.running_count() as i64);
                IpcResponse::OK
            }
            IpcRequest::CleanSandboxes { all, max_age_secs } => {
                reap_ended(&self.rt).await;
                let now_secs = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                let mut inv = self.rt.inventory.lock().await;
                let (examined, cleaned, skipped) =
                    inv.clean_for_uid(peer_uid, all, max_age_secs, now_secs);
                if cleaned > 0
                    && let Err(e) = inv.save(&self.rt.data_dir)
                {
                    return IpcResponse::Error {
                        message: format!("failed to persist sandbox record: {e}"),
                    };
                }
                IpcResponse::CleanReport {
                    examined,
                    cleaned,
                    skipped,
                }
            }
            IpcRequest::GetAuditEvents { sandbox_id, limit } => {
                if let Some(ref sid) = sandbox_id
                    && !crate::policy::validate_sandbox_id(sid)
                {
                    return IpcResponse::Error {
                        message: "invalid sandbox_id".to_string(),
                    };
                }
                let events = self.rt.audit_queue.lock().await.recent_for_uid(
                    peer_uid,
                    sandbox_id.as_deref(),
                    limit,
                );
                IpcResponse::AuditList { events }
            }
            IpcRequest::RegisterSandbox {
                sandbox_id,
                agent,
                started_at,
                pid,
                name,
                workdir,
                orca,
                gshell_version,
                guest_fingerprint,
                features,
            } => {
                // The reserved id labels failed-login events.
                if !crate::policy::validate_sandbox_id(&sandbox_id)
                    || sandbox_id == UNAUTHENTICATED_SANDBOX_ID
                {
                    return IpcResponse::Error {
                        message: "invalid sandbox_id".to_string(),
                    };
                }
                let agent = match crate::policy::validate_strict_text(&agent) {
                    Ok(a) => a,
                    Err(e) => {
                        return IpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                };
                if !crate::store::valid_timestamp(&started_at) {
                    return IpcResponse::Error {
                        message: "invalid started_at".to_string(),
                    };
                }
                // Read now: should the process end and its pid be reused while
                // this request is served, the times will differ.
                let process = pid.and_then(inspect_process);
                let Some(process) = process else {
                    return IpcResponse::Error {
                        message: "pid must name a running process visible to the daemon"
                            .to_string(),
                    };
                };
                let owner = match process.uid {
                    Some(uid) if uid == peer_uid => Ok(()),
                    Some(_) => Err("pid belongs to another user"),
                    // Other systems do not say without unsafe code.
                    None if cfg!(target_os = "linux") => Err("the owner of pid cannot be read"),
                    None => Ok(()),
                };
                #[cfg(test)]
                let owner = owner.or_else(|why| {
                    let any = self.rt.any_pid_owner.load(Ordering::SeqCst);
                    any.then_some(()).ok_or(why)
                });
                if let Err(why) = owner {
                    return IpcResponse::Error {
                        message: why.to_string(),
                    };
                }
                let pid_started = process.started;
                // Sandboxes that ended without saying so free their places.
                reap_ended(&self.rt).await;
                if let Err(message) =
                    may_register(&*self.rt.inventory.lock().await, &sandbox_id, peer_uid)
                {
                    return IpcResponse::Error { message };
                }
                sync_host_config(&self.rt).await;
                let snap = build_policy_snapshot(&self.rt).await;
                if !snap.allow_new_sandboxes {
                    return IpcResponse::Error {
                        message: snap
                            .deny_reason
                            .unwrap_or_else(|| "new sandboxes refused".to_string()),
                    };
                }
                let disabled = self
                    .rt
                    .config
                    .read()
                    .await
                    .disabled_harnesses
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&agent));
                if disabled || !managed_allows(&snap, &snap.policy.harnesses, &agent) {
                    return IpcResponse::Error {
                        message: format!("harness '{agent}' is not allowed by policy"),
                    };
                }
                // No lock is held here: a changed runtime is hashed again.
                let runtime = self.rt.runtime.check().await;
                if !runtime.installed {
                    return IpcResponse::Error {
                        message: format!(
                            "gVisor runtime is not verified, new sandboxes refused: {}",
                            runtime.note.unwrap_or_default()
                        ),
                    };
                }
                *self.rt.shared_policy.write().await = snap.policy;

                let tx = {
                    let guard = self.rt.audit_tx.lock().await;
                    guard.clone()
                };
                let audit_tx = match tx {
                    Some(t) => t,
                    None => {
                        let (t, _rx) = mpsc::channel(1);
                        t
                    }
                };
                let proxy = match start_egress_proxy_counting(
                    sandbox_id.clone(),
                    Arc::clone(&self.rt.shared_policy),
                    audit_tx,
                    peer_uid,
                    Arc::clone(&self.rt.audit_dropped),
                    Arc::clone(&self.rt.auth_failures),
                    Arc::clone(&self.rt.budget),
                )
                .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("failed to start egress proxy: {e}"),
                        };
                    }
                };
                let proxy_addr = proxy.listen_addr.to_string();
                let proxy_token = proxy.auth_token.clone();

                {
                    // Held until the proxy is in the table: `stop` takes the
                    // same lock, so it sees either both or neither.
                    let mut proxies = self.rt.proxies.lock().await;
                    if self.rt.stopped.load(Ordering::SeqCst) {
                        proxy.stop();
                        return IpcResponse::Error {
                            message: "module is stopped; new sandboxes refused".to_string(),
                        };
                    }
                    let mut inv = self.rt.inventory.lock().await;
                    // Re-check under the lock that writes the record.
                    if let Err(message) = may_register(&inv, &sandbox_id, peer_uid) {
                        proxy.stop();
                        return IpcResponse::Error { message };
                    }
                    inv.upsert(SandboxRecord {
                        sandbox_id: sandbox_id.clone(),
                        agent,
                        state: "running".to_string(),
                        started_at,
                        pid,
                        pending_stop: false,
                        owner_uid: Some(peer_uid),
                        boot_id: current_boot_id(),
                        pid_seen: true,
                        pid_started,
                        name,
                        workdir,
                        orca,
                        gshell_version,
                        guest_fingerprint,
                        features,
                    });
                    if let Err(e) = inv.save(&self.rt.data_dir) {
                        proxy.stop();
                        return IpcResponse::Error {
                            message: format!("failed to persist sandbox record: {e}"),
                        };
                    }
                    self.rt
                        .metrics
                        .running_sandboxes
                        .set(inv.running_count() as i64);
                    if let Some(old) = proxies.insert(sandbox_id, proxy) {
                        old.stop();
                    }
                }
                IpcResponse::Registered {
                    egress_proxy_addr: proxy_addr,
                    proxy_token,
                }
            }
            IpcRequest::UpdateSandboxState { sandbox_id, state } => {
                if !crate::policy::validate_sandbox_id(&sandbox_id) {
                    return IpcResponse::Error {
                        message: "invalid sandbox_id".to_string(),
                    };
                }
                // Held from the ownership check to the end of the action, in
                // the order registration takes them.
                let mut proxies = self.rt.proxies.lock().await;
                let mut inv = self.rt.inventory.lock().await;
                if !inv.is_owned_by(&sandbox_id, peer_uid) {
                    return IpcResponse::Error {
                        message: "sandbox is not owned by this peer".to_string(),
                    };
                }
                match state.as_str() {
                    "running" => {
                        if inv.get(&sandbox_id).is_some_and(|r| r.state == "running") {
                            IpcResponse::OK
                        } else {
                            IpcResponse::Error {
                                message: "a stopping or stopped sandbox cannot resume".to_string(),
                            }
                        }
                    }
                    "stopped" => {
                        if let Some(p) = proxies.remove(&sandbox_id) {
                            p.stop();
                        }
                        inv.mark_stopped(&sandbox_id);
                        if let Err(e) = inv.save(&self.rt.data_dir) {
                            return IpcResponse::Error {
                                message: format!("failed to persist sandbox record: {e}"),
                            };
                        }
                        self.rt
                            .metrics
                            .running_sandboxes
                            .set(inv.running_count() as i64);
                        IpcResponse::OK
                    }
                    _ => IpcResponse::Error {
                        message: "unsupported sandbox state".to_string(),
                    },
                }
            }
            IpcRequest::RecordAudit { events: offered } => {
                // Only events of this peer's own sandboxes are taken; each
                // other one is refused and counted.
                let mut events = Vec::new();
                // Positions in the request of the events taken, and refused.
                let (mut taken, mut refused) = (Vec::new(), Vec::new());
                {
                    let inv = self.rt.inventory.lock().await;
                    for (position, event) in offered.into_iter().enumerate() {
                        if inv.is_owned_by(&event.sandbox_id, peer_uid) {
                            taken.push(position);
                            events.push(event);
                        } else {
                            refused.push(position);
                        }
                    }
                }
                let unowned = refused.len();
                count_lost(&self.rt, unowned as u64);
                if let Some(field) = events.iter().find_map(|ev| validate_audit_event(ev).err()) {
                    // The whole batch is refused, so all of it is lost.
                    let lost = events.len() as u64;
                    self.rt.audit_dropped.fetch_add(lost, Ordering::Relaxed);
                    self.rt.metrics.audit_dropped_total.inc_by(lost);
                    return IpcResponse::Error {
                        message: format!("invalid audit event field: {field}"),
                    };
                }
                for ev in &events {
                    count_decision(&self.rt, ev);
                }
                let (unstored, failure) =
                    match enqueue_audit(&self.rt, Some(peer_uid), events).await {
                        Ok(written) => written,
                        Err(message) => return IpcResponse::Error { message },
                    };
                let accepted = taken.len() - unstored.len();
                refused.extend(unstored.iter().filter_map(|&n| taken.get(n)));
                refused.sort_unstable();
                // An error only if nothing was stored: the client may then
                // send it all again without duplicating anything.
                if accepted == 0 && !refused.is_empty() {
                    let message = if unowned == refused.len() {
                        format!(
                            "refused {unowned} audit events for sandboxes this peer does not own"
                        )
                    } else {
                        failure.unwrap_or_else(|| "no audit event could be stored".to_string())
                    };
                    return IpcResponse::Error { message };
                }
                IpcResponse::Ok {
                    audit: Some(AuditReceipt {
                        accepted,
                        refused: refused.len(),
                        refused_positions: refused,
                    }),
                }
            }
            IpcRequest::BrokerCall { request } => {
                let snap = build_policy_snapshot(&self.rt).await;
                let macos_pinned = {
                    let cfg = self.rt.config.read().await;
                    cfg.macos_runtime_sha256.is_some() && cfg.macos_runtime_url.is_some()
                };
                let broker =
                    CoreSystemBroker::with_default_grants_and_pin(snap.policy, macos_pinned);
                // Never trust a caller-supplied module name over the user UDS.
                match broker.execute(MODULE_NAME, request).await {
                    Ok(response) => IpcResponse::Broker { response },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::CheckFsAccess { path } => {
                let snap = build_policy_snapshot(&self.rt).await;
                // The home is the peer's own, from the system, never the client's.
                // Without one, `~` entries cannot be applied, so the check is denied.
                let decision = self
                    .rt
                    .fs
                    .run(peer_uid, move || {
                        home_of(peer_uid).map(|home| resolve_fs(&snap.policy, &path, Some(&home)))
                    })
                    .await
                    .flatten();
                // A check that does not finish in time is a denial.
                let (access, resolved_path) =
                    decision.map_or((FsAccess::Deny, None), |d| (d.access, d.resolved));
                IpcResponse::FsDecision {
                    access: IpcResponse::fs_access_label(access).to_string(),
                    resolved_path,
                }
            }
            IpcRequest::PlanMcpIsolation {
                mode,
                extra_ro,
                extra_rw,
                ports,
                server,
            } => {
                let flags = current_flags(&self.rt);
                let snap = build_policy_snapshot(&self.rt).await;
                let managed = snap.managed;
                if managed && !snap.allow_new_sandboxes {
                    return IpcResponse::Error {
                        message: snap
                            .deny_reason
                            .unwrap_or_else(|| "new sandboxes refused".to_string()),
                    };
                }
                let cfg_mode = self.rt.config.read().await.mcp_isolation_mode;
                // The kill switch never weakens a managed machine.
                let effective_mode = if !flags.mcp_isolation && !managed {
                    crate::plugins::McpIsolationMode::Host
                } else if cfg_mode == crate::plugins::McpIsolationMode::Os {
                    crate::plugins::McpIsolationMode::Os
                } else {
                    mode
                };
                let planned = self
                    .rt
                    .fs
                    .run(peer_uid, move || {
                        let home = home_of(peer_uid);
                        build_mcp_isolation_plan(
                            effective_mode,
                            std::env::consts::OS,
                            &extra_ro,
                            &extra_rw,
                            &ports,
                            home.as_deref(),
                            managed.then_some(ManagedMcp {
                                policy: &snap.policy,
                                server: server.as_deref(),
                            }),
                        )
                    })
                    .await
                    .unwrap_or_else(|| {
                        Err(AiSandboxError::Policy(
                            "path checks did not finish in time".to_string(),
                        ))
                    });
                match planned {
                    Ok(plan) => IpcResponse::McpPlan {
                        plan: Box::new(plan),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
        }
    }
}

fn count_decision(rt: &ModuleRuntime, event: &AuditEvent) {
    let decision = if event.allowed { "allowed" } else { "denied" };
    rt.metrics
        .egress_decisions_total
        .with_label_values(&[decision])
        .inc();
}

async fn record_proxy_event(rt: &ModuleRuntime, event: AuditEvent) {
    count_decision(rt, &event);
    let inventory = rt.inventory.lock().await;
    let owner = inventory.get(&event.sandbox_id).and_then(|r| r.owner_uid);
    drop(inventory);
    // Failures are counted and logged by the writer; nobody awaits a reply.
    let _ = enqueue_audit(rt, owner, vec![event]).await;
}

/// Stores the proxies' events until `stopping`, then what they had already
/// queued. Both end [`AUDIT_DRAIN_DEADLINE`] after `stopping`, whatever the
/// queue is doing; what is left is counted as dropped.
async fn sink_audit(
    rt: &ModuleRuntime,
    mut rx: mpsc::Receiver<AuditEvent>,
    stopping: CancellationToken,
) {
    let deadline = async {
        stopping.cancelled().await;
        tokio::time::sleep(AUDIT_DRAIN_DEADLINE).await;
    };
    let store = async {
        loop {
            tokio::select! {
                _ = stopping.cancelled() => break,
                maybe_event = rx.recv() => {
                    let Some(event) = maybe_event else { break };
                    record_proxy_event(rt, event).await;
                }
            }
        }
        rx.close();
        while let Some(event) = rx.recv().await {
            record_proxy_event(rt, event).await;
        }
    };
    tokio::select! {
        biased;
        _ = store => {}
        _ = deadline => {}
    }
    rx.close();
    count_lost(rt, rx.len() as u64);
    let flush = async {
        let queue = Arc::clone(&rt.audit_queue).lock_owned().await;
        tokio::task::spawn_blocking(move || queue.flush()).await
    };
    match tokio::time::timeout(AUDIT_FLUSH_DEADLINE, flush).await {
        Ok(Ok(Ok(()))) => {}
        failed => tracing::warn!(?failed, "failed to persist the audit drop count"),
    }
}

fn count_lost(rt: &ModuleRuntime, events: u64) {
    rt.audit_dropped.fetch_add(events, Ordering::Relaxed);
    rt.metrics.audit_dropped_total.inc_by(events);
}

/// Counts events as dropped if whoever waits to store them gives up.
struct Unstored<'a> {
    rt: &'a ModuleRuntime,
    events: u64,
}

impl Drop for Unstored<'_> {
    fn drop(&mut self) {
        count_lost(self.rt, self.events);
    }
}

/// The positions, among the events handed to the queue, of those it did not
/// store, and why the last write failed, if one did. (A tuple: only the IPC
/// handler, which is not built everywhere, reads it.)
type Written = (Vec<usize>, Option<String>);

/// Appends `events` to the audit queue on a blocking thread: a full queue
/// rewrites and syncs its log, which must not stall the async runtime.
async fn enqueue_audit(
    rt: &ModuleRuntime,
    owner: Option<u32>,
    events: Vec<AuditEvent>,
) -> Result<Written, String> {
    let count = events.len() as u64;
    let mut unstored = Unstored { rt, events: count };
    let mut queue = Arc::clone(&rt.audit_queue).lock_owned().await;
    // From here the blocking thread keeps them, awaited or not.
    unstored.events = 0;
    let written = tokio::task::spawn_blocking(move || {
        let before = queue.dropped();
        let mut unstored = Vec::new();
        let mut failure = None;
        for (position, event) in events.into_iter().enumerate() {
            // One too large for the queue is counted as dropped by `push`.
            if !queue.takes(&event) {
                unstored.push(position);
            }
            if let Err(err) = queue.push_for(owner, event) {
                tracing::warn!(error = %err, "failed to store audit event");
                queue.record_lost();
                unstored.push(position);
                failure = Some(format!("failed to store audit event: {err}"));
            }
        }
        if failure.is_some()
            && let Err(err) = queue.flush()
        {
            tracing::warn!(error = %err, "failed to persist the audit drop count");
        }
        let dropped = queue.dropped().saturating_sub(before);
        unstored.dedup();
        (dropped, queue.len(), (unstored, failure))
    })
    .await;
    match written {
        Ok((dropped, depth, written)) => {
            rt.metrics.audit_dropped_total.inc_by(u64::from(dropped));
            rt.metrics.audit_queue_depth.set(depth as i64);
            Ok(written)
        }
        Err(err) => {
            tracing::error!(error = %err, "audit writer task failed");
            rt.audit_dropped.fetch_add(count, Ordering::Relaxed);
            rt.metrics.audit_dropped_total.inc_by(count);
            Err("audit writer failed".to_string())
        }
    }
}

/// Returns whether `name` passes a managed allow-list. Unmanaged machines are
/// not restricted by the policy lists; managed machines allow only listed names.
fn managed_allows(snap: &PolicySnapshot, allowed: &[String], name: &str) -> bool {
    !snap.managed || allowed.iter().any(|a| a == name)
}

async fn build_policy_snapshot(rt: &ModuleRuntime) -> PolicySnapshot {
    // Acquire config, config_error, state, and inventory sequentially (never nested)
    // to prevent deadlocks.
    let cfg = rt.config.read().await.clone();
    let config_error = rt.config_error.lock().await.clone();
    let managed = rt.managed.load(Ordering::SeqCst);
    let st_snap = {
        let st = rt.state.lock().await;
        st.clone()
    };
    let inv_items = {
        let inv = rt.inventory.lock().await;
        inv.list()
    };
    let flags = current_flags(rt);
    let rt_status = rt.runtime.last();
    let runtime_path = if rt_status.installed {
        current_runtime_path(&bin_dir_of(&cfg, &rt.data_dir), &rt_status.binary_name)
            .map(|p| p.display().to_string())
    } else {
        None
    };
    let daemon_version = MODULE_VERSION.to_string();
    let daemon_pid = std::process::id();

    let mut stop_ids = std::collections::BTreeSet::new();
    for rec in inv_items {
        if rec.pending_stop {
            stop_ids.insert(rec.sandbox_id);
        }
    }

    let make_snap = |policy, etag, is_managed, allow_new_sandboxes, deny_reason| PolicySnapshot {
        policy,
        etag,
        managed: is_managed,
        allow_new_sandboxes,
        deny_reason,
        stop_sandbox_ids: stop_ids.into_iter().collect(),
        flags: flags.clone(),
        runtime_path,
        daemon_version,
        daemon_pid,
    };

    if let Some(err) = config_error {
        let last_good = rt.shared_policy.read().await.clone();
        return make_snap(
            last_good,
            cfg.policy_etag.clone().or(st_snap.policy_etag.clone()),
            managed,
            false,
            Some(format!("{err}; refusing new sandboxes")),
        );
    }

    if let Some(err) = &rt.state_error {
        return make_snap(
            EffectivePolicy::default(),
            None,
            true,
            false,
            Some(format!("{err}; refusing new sandboxes")),
        );
    }
    if managed && cfg.mode == SandboxMode::Unmanaged {
        // Deny all: the persisted policy predates the local overlays.
        return make_snap(
            EffectivePolicy::default(),
            None,
            true,
            false,
            Some(
                "mode is unmanaged but this machine is under a managed policy; refusing new sandboxes"
                    .to_string(),
            ),
        );
    }
    if !managed {
        let local = cfg.local_policy_path.as_ref();
        let paths = local.into_iter().chain(&cfg.local_overlays);
        let mut contents = rt.local_files.read(paths.clone().cloned().collect()).await;
        // Unmanaged only: a managed machine fails closed at once.
        for (path, content) in paths.zip(&mut contents) {
            let read = std::mem::replace(content, Ok(String::new()));
            *content = rt.local_files.or_last_good(path, read);
        }
        let mut contents = contents
            .into_iter()
            .map(|content| content.map_err(AiSandboxError::Policy));
        let mut next = move || {
            contents
                .next()
                .unwrap_or_else(|| Err(AiSandboxError::Policy("the file was not read".to_string())))
        };
        let mut policy = if let Some(path) = local {
            match next().and_then(|raw| compile_unmanaged_policy(&raw)) {
                Ok(p) => p,
                Err(err) => {
                    return make_snap(
                        EffectivePolicy::default(),
                        None,
                        false,
                        false,
                        Some(format!("local policy '{path}' invalid: {err}")),
                    );
                }
            }
        } else {
            EffectivePolicy::default()
        };
        policy.gvisor.enforce_tls_sni = flags.sni_check;
        policy.gvisor.enforce_binary_identity = flags.binary_check;
        policy.gvisor.guest_landlock = flags.guest_landlock;
        for ov in &cfg.local_overlays {
            match next().and_then(|raw| apply_managed_overlay(&policy, &raw)) {
                Ok(merged) => policy = merged,
                Err(err) => {
                    return make_snap(
                        EffectivePolicy::default(),
                        None,
                        false,
                        false,
                        Some(format!("overlay '{ov}' rejected: {err}")),
                    );
                }
            }
        }
        return make_snap(policy, None, false, true, None);
    }

    // Managed: the config policy is authoritative. With none, deny all: the
    // persisted policy predates overlays that an emptied config no longer
    // lists, so serving it could widen access.
    let Some(input) = &cfg.policy else {
        return make_snap(
            EffectivePolicy::default(),
            None,
            true,
            false,
            Some("managed policy missing from module config; refusing new sandboxes".to_string()),
        );
    };
    // An unusable policy keeps the last good one (plus the configured
    // overlays) covering sandboxes that are already running.
    let (mut allow_new, mut deny_reason, mut policy) = match compile_policy_input(input.clone()) {
        Ok(p) => (true, None, p),
        Err(e) => (
            false,
            Some(format!("managed policy invalid: {e}")),
            st_snap.policy.clone().unwrap_or_default(),
        ),
    };

    let overlays = rt.local_files.read(cfg.local_overlays.clone()).await;
    for (ov, content) in cfg.local_overlays.iter().zip(overlays) {
        match content
            .map_err(AiSandboxError::Policy)
            .and_then(|raw| apply_managed_overlay(&policy, &raw))
        {
            Ok(merged) => policy = merged,
            Err(err) => {
                // Overlays may only tighten, so a rejected one must fail
                // closed for running sandboxes too: serve deny-all, never the
                // partially merged policy (it could still hold entries that
                // this overlay was meant to remove).
                allow_new = false;
                deny_reason = Some(format!("overlay '{ov}' rejected: {err}"));
                policy = EffectivePolicy::default();
                break;
            }
        }
    }

    let etag = cfg.policy_etag.clone().or(st_snap.policy_etag.clone());
    make_snap(policy, etag, true, allow_new, deny_reason)
}

fn current_flags(rt: &ModuleRuntime) -> ResolvedFlags {
    ResolvedFlags::from_license(rt.host.license().as_ref())
}

/// Removes the runtime, and the directory if it was this module that chose it
/// and nothing else is in it. Callers hold the install lock.
fn remove_runtime(cfg: &ModuleConfig, data_dir: &std::path::Path) -> Result<(), ModuleError> {
    let dir = bin_dir_of(cfg, data_dir);
    uninstall_runtime(&dir).map_err(|e| ModuleError::new(e.to_string()))?;
    if cfg.runtime_bin_dir.is_none()
        && let Err(e) = std::fs::remove_dir(&dir)
        && !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
        )
    {
        return Err(ModuleError::new(format!(
            "could not remove {}: {e}",
            dir.display()
        )));
    }
    Ok(())
}

/// Repairs the runtime directory, if it is the default one.
fn repair_default_bin_dir(config: &ModuleConfig, data_dir: &std::path::Path) {
    if config.runtime_bin_dir.is_some() {
        return;
    }
    if let Err(err) = repair_bin_dir(&bin_dir_of(config, data_dir)) {
        // The runtime check refuses the directory and says why.
        tracing::warn!(error = %err, "cannot repair the runtime directory");
    }
}

fn bin_dir_of(config: &ModuleConfig, data_dir: &std::path::Path) -> PathBuf {
    config
        .runtime_bin_dir
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("bin"))
}

#[cfg(test)]
mod tests {
    /// Peer UID for handler tests: this process's own, so that connections
    /// the tests make to a sandbox's proxy come from its owner.
    fn test_owner_uid() -> u32 {
        #[cfg(unix)]
        {
            nix::unistd::geteuid().as_raw()
        }
        #[cfg(not(unix))]
        {
            1000
        }
    }

    use super::*;
    use penguin_sdk::{
        EventSink, LogLevel, Logger, Metrics, MetricsError, SecretError, SecretStore,
    };
    use std::sync::Mutex as StdMutex;
    use tempfile::TempDir;

    struct TestLogger;
    impl Logger for TestLogger {
        fn log(&self, _level: LogLevel, _msg: &str, _fields: &[(&str, &str)]) {}
    }

    struct TestEvents;
    impl EventSink for TestEvents {
        fn publish(&self, _event: penguin_sdk::Event) {}
    }

    #[derive(Default)]
    struct TestSecrets {
        map: StdMutex<HashMap<String, Vec<u8>>>,
        fail_set: AtomicBool,
    }

    #[async_trait]
    impl SecretStore for TestSecrets {
        async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
            self.map
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(SecretError::NotFound)
        }
        async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
            if self.fail_set.load(Ordering::SeqCst) {
                return Err(SecretError::Other("read-only store".to_string()));
            }
            self.map
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<(), SecretError> {
            self.map
                .lock()
                .unwrap()
                .remove(key)
                .map(|_| ())
                .ok_or(SecretError::NotFound)
        }
    }

    struct TestLicense;
    impl penguin_sdk::LicenseChecker for TestLicense {
        fn feature_enabled(&self, _key: &str) -> bool {
            false
        }
        fn tier(&self) -> String {
            String::new()
        }
    }

    struct TestMetrics {
        registry: prometheus::Registry,
    }
    impl Metrics for TestMetrics {
        fn register(
            &self,
            collector: Box<dyn prometheus::core::Collector>,
        ) -> Result<(), MetricsError> {
            self.registry
                .register(collector)
                .map_err(|e| MetricsError(e.to_string()))
        }
    }

    struct TestHost {
        dir: PathBuf,
        secrets: Arc<TestSecrets>,
        metrics: Arc<TestMetrics>,
        config: Vec<u8>,
    }

    impl HostServices for TestHost {
        fn logger(&self) -> Arc<dyn Logger> {
            Arc::new(TestLogger)
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            Arc::clone(&self.secrets) as Arc<dyn SecretStore>
        }
        fn license(&self) -> Arc<dyn penguin_sdk::LicenseChecker> {
            Arc::new(TestLicense)
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            Arc::clone(&self.metrics) as Arc<dyn Metrics>
        }
        fn config(&self) -> Vec<u8> {
            self.config.clone()
        }
        fn data_dir(&self) -> PathBuf {
            self.dir.clone()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            Arc::new(TestEvents)
        }
    }

    /// A module that accepts the stand-in runtime put in `dir`/bin.
    fn test_module(dir: &TempDir) -> AiSandboxModule {
        let mut module = AiSandboxModule::new();
        module.test_pin = Some(crate::installer::test_runtime::seed(
            &dir.path().join("bin"),
        ));
        module
    }

    /// Quotes a filesystem path as a YAML double-quoted scalar (escapes Windows `\`).
    fn yaml_path(path: &std::path::Path) -> String {
        serde_json::to_string(&path.display().to_string()).expect("valid utf-8 test path")
    }

    fn make_host(dir: &TempDir) -> Arc<TestHost> {
        Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: Vec::new(),
        })
    }

    #[tokio::test]
    async fn hub_api_config_and_flags_gate_plugins_and_harnesses() {
        let dir = TempDir::new().unwrap();
        let cfg = b"plugins_enabled: true\nallowed_plugins: [\"github-mcp\"]\ndisabled_harnesses: [\"opencode\"]\n";
        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: cfg.to_vec(),
        });
        let module = test_module(&dir);
        module.init(host).await.unwrap();

        let h_res = module
            .dispatch(
                &["harness".to_string(), "list".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let h_list: Vec<crate::plugins::HarnessProfile> =
            serde_json::from_slice(&h_res.json).unwrap();
        assert!(h_list.iter().any(|h| h.name == "claude"));
        assert!(!h_list.iter().any(|h| h.name == "opencode"));

        let f_res = module
            .dispatch(&["flags".to_string()], &HashMap::new(), &[])
            .await
            .unwrap();
        assert_eq!(f_res.exit_code, 0);

        // Disallowed plugin is rejected by hub-api allowlist.
        let bad_manifest = dir.path().join("bad.json");
        std::fs::write(
            &bad_manifest,
            r#"{"name":"unapproved","version":"1.0.0","kind":"mcp"}"#,
        )
        .unwrap();
        let err = module
            .dispatch(
                &["plugin".to_string(), "install".to_string()],
                &HashMap::new(),
                &[bad_manifest.display().to_string()],
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("allowed_plugins"));
    }

    #[tokio::test]
    async fn hub_api_inline_policy_is_enforced_without_direct_enrollment() {
        let dir = TempDir::new().unwrap();
        let cfg = br#"
policy:
  version: 1
  network:
    endpoints:
      - host: api.github.com
        port: 443
        binaries: ["/usr/bin/git"]
        allow_private: false
  resources:
    cpus: 2
    mem_mib: 2048
"#;
        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: cfg.to_vec(),
        });
        let module = test_module(&dir);
        module.init(host).await.unwrap();

        let res = module
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let snap: PolicySnapshot = serde_json::from_slice(&res.json).unwrap();
        assert!(snap.managed);
        assert_eq!(snap.policy.resources.cpus, 2);
        assert_eq!(snap.policy.network.endpoints[0].host, "api.github.com");
    }

    #[tokio::test]
    async fn managed_mode_refuses_sandboxes_before_enrollment_and_on_bad_overlay() {
        let dir = TempDir::new().unwrap();
        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: b"mode: managed\n".to_vec(),
        });
        let module = test_module(&dir);
        module.init(host).await.unwrap();

        let res = module
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let snap: PolicySnapshot = serde_json::from_slice(&res.json).unwrap();
        assert!(!snap.allow_new_sandboxes);

        // Broken overlay must fail closed in unmanaged mode too. A fresh
        // directory: the one above is now marked managed.
        let dir = TempDir::new().unwrap();
        let bad_ov = dir.path().join("bad_overlay.yaml");
        std::fs::write(&bad_ov, "replace: true\n").unwrap();
        let cfg = format!("local_overlays: [{}]\n", yaml_path(&bad_ov));
        let host2 = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: cfg.into_bytes(),
        });
        let m2 = AiSandboxModule::new();
        m2.init(host2).await.unwrap();
        let res2 = m2
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let snap2: PolicySnapshot = serde_json::from_slice(&res2.json).unwrap();
        assert!(!snap2.allow_new_sandboxes);
        assert!(snap2.deny_reason.unwrap().contains("rejected"));
    }

    #[tokio::test]
    async fn register_sandbox_starts_live_egress_proxy() {
        let dir = TempDir::new().unwrap();
        let host = make_host(&dir);
        let module = test_module(&dir);
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        let handler = RuntimeIpcHandler { rt: Arc::clone(rt) };

        let resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::RegisterSandbox {
                    sandbox_id: "sbx-proxy-1".to_string(),
                    agent: "claude".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid: Some(std::process::id()),
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
            .await;
        match resp {
            IpcResponse::Registered {
                egress_proxy_addr,
                proxy_token,
            } => {
                assert!(egress_proxy_addr.starts_with("127.0.0.1:"));
                assert_eq!(proxy_token.len(), 64);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let stop_resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-proxy-1".to_string(),
                    state: "stopped".to_string(),
                },
            )
            .await;
        assert!(matches!(stop_resp, IpcResponse::Ok { .. }));
    }

    #[tokio::test]
    async fn ipc_peer_only_touches_sandboxes_it_owns() {
        let dir = TempDir::new().unwrap();
        let host = make_host(&dir);
        let module = test_module(&dir);
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        let handler = RuntimeIpcHandler { rt: Arc::clone(rt) };
        let owner = test_owner_uid();
        let other = test_owner_uid() + 1;
        rt.any_pid_owner.store(true, Ordering::SeqCst);

        let register = |uid: u32, id: &str| {
            handler.handle(
                uid,
                IpcRequest::RegisterSandbox {
                    sandbox_id: id.to_string(),
                    agent: "claude".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid: Some(std::process::id()),
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
        };
        assert!(matches!(
            register(owner, "sbx-own-1").await,
            IpcResponse::Registered { .. }
        ));
        // A second UID cannot take over a live sandbox id.
        assert!(matches!(
            register(other, "sbx-own-1").await,
            IpcResponse::Error { .. }
        ));
        // Invalid ids and free-text agents are refused at the boundary.
        assert!(matches!(
            register(owner, "../escape").await,
            IpcResponse::Error { .. }
        ));

        // Another peer cannot change state or record audit for the sandbox.
        let steal = handler
            .handle(
                other,
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-own-1".to_string(),
                    state: "stopped".to_string(),
                },
            )
            .await;
        assert!(matches!(steal, IpcResponse::Error { .. }));
        let audit_event = |id: &str| AuditEvent {
            event_id: "00000000-0000-4000-8000-000000000042".to_string(),
            occurred_at: "2026-12-26T10:00:00Z".to_string(),
            sandbox_id: id.to_string(),
            host: Some("api.github.com".to_string()),
            port: 443,
            allowed: true,
            reason: Some("allowed".to_string()),
            binary_path: None,
            matched_rule: None,
        };
        let forged = handler
            .handle(
                other,
                IpcRequest::RecordAudit {
                    events: vec![audit_event("sbx-own-1")],
                },
            )
            .await;
        assert!(matches!(forged, IpcResponse::Error { .. }));
        // The owner's own audit is accepted, but an event for a sandbox the
        // peer does not own is refused by itself.
        let mixed = handler
            .handle(
                owner,
                IpcRequest::RecordAudit {
                    events: vec![audit_event("sbx-own-1"), audit_event("sbx-not-mine")],
                },
            )
            .await;
        assert_eq!(receipt(mixed), (1, 1, vec![1]));
        // The owner's event is stored; the other is refused and counted.
        assert_eq!(detail(&module, "audit_queue_depth").await.unwrap(), "1");
        assert_eq!(detail(&module, "audit_dropped").await.unwrap(), "2");

        // Owner reports running -> stopped only after the stop is confirmed.
        let resume = handler
            .handle(
                owner,
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-own-1".to_string(),
                    state: "running".to_string(),
                },
            )
            .await;
        assert!(matches!(resume, IpcResponse::Ok { .. }));
        let unknown_state = handler
            .handle(
                owner,
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-own-1".to_string(),
                    state: "exploded".to_string(),
                },
            )
            .await;
        assert!(matches!(unknown_state, IpcResponse::Error { .. }));
    }

    #[tokio::test]
    async fn stop_reports_stopping_and_closes_proxy_until_confirmed() {
        let dir = TempDir::new().unwrap();
        let host = make_host(&dir);
        let module = test_module(&dir);
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        let handler = RuntimeIpcHandler { rt: Arc::clone(rt) };
        let owner = test_owner_uid();

        let resp = handler
            .handle(
                owner,
                IpcRequest::RegisterSandbox {
                    sandbox_id: "sbx-stop-1".to_string(),
                    agent: "claude".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid: Some(std::process::id()),
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
            .await;
        let addr = match resp {
            IpcResponse::Registered {
                egress_proxy_addr, ..
            } => egress_proxy_addr,
            other => panic!("unexpected response: {other:?}"),
        };
        assert!(rt.proxies.lock().await.contains_key("sbx-stop-1"));

        let out = module
            .dispatch(
                &["stop".to_string()],
                &HashMap::new(),
                &["sbx-stop-1".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(out.output.contains("end not yet confirmed"));

        // The proxy is gone at once, and the record is "stopping", not "stopped".
        assert!(!rt.proxies.lock().await.contains_key("sbx-stop-1"));
        // The listener is dropped by the accept task once it observes the
        // cancel, so poll until the port refuses rather than assuming it is
        // closed on the first connect.
        // Windows loopback connect() retries SYN for ~2s before returning
        // WSAECONNREFUSED, so allow headroom beyond that.
        let closed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if tokio::net::TcpStream::connect(addr.as_str()).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(closed.is_ok(), "proxy listener still accepting after stop");
        {
            let inv = rt.inventory.lock().await;
            let rec = inv.get("sbx-stop-1").unwrap();
            assert_eq!(rec.state, "stopping");
            assert!(rec.pending_stop);
        }

        // The snapshot keeps asking for the stop until the owner confirms it.
        let snap = build_policy_snapshot(rt).await;
        assert!(snap.stop_sandbox_ids.contains(&"sbx-stop-1".to_string()));

        let done = handler
            .handle(
                owner,
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-stop-1".to_string(),
                    state: "stopped".to_string(),
                },
            )
            .await;
        assert!(matches!(done, IpcResponse::Ok { .. }));
        let snap2 = build_policy_snapshot(rt).await;
        assert!(!snap2.stop_sandbox_ids.contains(&"sbx-stop-1".to_string()));
    }

    #[tokio::test]
    async fn module_commands_ipc_and_error_paths_work_end_to_end() {
        let dir = TempDir::new().unwrap();
        let ov_path = dir.path().join("good_ov.yaml");
        std::fs::write(&ov_path, "resources:\n  cpus: 2\n").unwrap();
        let cfg = format!(
            "local_overlays: [{}]\nauto_install_runtime: false\nuser_socket_path: {}\n",
            yaml_path(&ov_path),
            yaml_path(&dir.path().join("s.sock"))
        );

        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: cfg.into_bytes(),
        });
        let module = test_module(&dir);
        assert_eq!(module.health().await.level, HealthLevel::Unhealthy);
        module.init(host).await.unwrap();
        assert_eq!(module.health().await.level, HealthLevel::Degraded);
        assert!(module.config_schema().is_some());
        assert!(!module.commands().is_empty());

        module.start().await.unwrap();
        assert_eq!(module.status().await.unwrap().state, ModuleState::Running);

        // Exercise commands: status, policy check, list, stop, broker, plugin lifecycle.
        assert_eq!(
            module
                .dispatch(&["status".to_string()], &HashMap::new(), &[])
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["policy".to_string(), "check".to_string()],
                    &HashMap::new(),
                    &[]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(&["list".to_string()], &HashMap::new(), &[])
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["stop".to_string()],
                    &HashMap::new(),
                    &["nonexistent".to_string()]
                )
                .await
                .unwrap()
                .exit_code,
            1
        );
        assert_eq!(
            module
                .dispatch(
                    &["broker".to_string(), "capabilities".to_string()],
                    &HashMap::new(),
                    &[]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );

        let manifest_path = dir.path().join("p.json");
        std::fs::write(
            &manifest_path,
            r#"{"name":"p1","version":"1.0.0","kind":"mcp"}"#,
        )
        .unwrap();
        assert_eq!(
            module
                .dispatch(
                    &["plugin".to_string(), "install".to_string()],
                    &HashMap::new(),
                    &[manifest_path.display().to_string()]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["plugin".to_string(), "list".to_string()],
                    &HashMap::new(),
                    &[]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["plugin".to_string(), "disable".to_string()],
                    &HashMap::new(),
                    &["p1".to_string()]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["plugin".to_string(), "enable".to_string()],
                    &HashMap::new(),
                    &["p1".to_string()]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );
        assert_eq!(
            module
                .dispatch(
                    &["plugin".to_string(), "remove".to_string()],
                    &HashMap::new(),
                    &["p1".to_string()]
                )
                .await
                .unwrap()
                .exit_code,
            0
        );

        // Exercise IPC CheckFsAccess, PlanMcpIsolation, BrokerCall, RecordAudit.
        let rt = module.rt().unwrap();
        let handler = RuntimeIpcHandler { rt: Arc::clone(rt) };
        let fs_resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::CheckFsAccess {
                    path: "/etc/passwd".to_string(),
                },
            )
            .await;
        assert!(matches!(fs_resp, IpcResponse::FsDecision { .. }));

        let mcp_resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::PlanMcpIsolation {
                    mode: crate::plugins::McpIsolationMode::Os,
                    extra_ro: vec!["/opt/docs".to_string()],
                    extra_rw: vec![],
                    ports: vec![443],
                    server: None,
                },
            )
            .await;
        assert!(matches!(mcp_resp, IpcResponse::McpPlan { .. }));

        let broker_resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::BrokerCall {
                    request: penguin_sdk::BrokerRequest::GitSign {
                        payload: b"tree 123\n\nmsg".to_vec(),
                    },
                },
            )
            .await;
        // Signing is not implemented: refused with an error, never a success.
        assert!(
            matches!(&broker_resp, IpcResponse::Error { message } if message.contains("not supported")),
            "{broker_resp:?}"
        );

        let registered = handler
            .handle(
                test_owner_uid(),
                IpcRequest::RegisterSandbox {
                    sandbox_id: "sbx-1".to_string(),
                    agent: "claude".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid: Some(std::process::id()),
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
            .await;
        assert!(matches!(registered, IpcResponse::Registered { .. }));
        let audit_resp = handler
            .handle(
                test_owner_uid(),
                IpcRequest::RecordAudit {
                    events: vec![AuditEvent {
                        event_id: "00000000-0000-4000-8000-000000000099".to_string(),
                        occurred_at: "2026-12-26T10:00:00Z".to_string(),
                        sandbox_id: "sbx-1".to_string(),
                        host: Some("api.github.com".to_string()),
                        port: 443,
                        allowed: true,
                        reason: Some("allowed".to_string()),
                        binary_path: None,
                        matched_rule: None,
                    }],
                },
            )
            .await;
        assert!(matches!(audit_resp, IpcResponse::Ok { .. }));

        module.stop().await.unwrap();
    }

    #[tokio::test]
    async fn configured_policy_etag_is_reported_as_applied_policy_version() {
        let dir = TempDir::new().unwrap();
        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: format!("policy_etag: {}\n", "ab".repeat(32)).into_bytes(),
        });
        let module = test_module(&dir);
        module.init(host).await.unwrap();
        let status = module.status().await.unwrap();
        assert_eq!(
            status.detail.get("applied_policy_etag").map(String::as_str),
            Some("ab".repeat(32).as_str())
        );
    }

    #[tokio::test]
    async fn managed_policy_allowlists_harnesses_and_plugins() {
        let dir = TempDir::new().unwrap();
        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: b"plugins_enabled: true\npolicy:\n  version: 1\n  harnesses: [claude]\n"
                .to_vec(),
        });
        let module = test_module(&dir);
        module.init(host).await.unwrap();

        let res = module
            .dispatch(
                &["harness".to_string(), "list".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let names: Vec<String> = serde_json::from_slice::<Vec<serde_json::Value>>(&res.json)
            .unwrap()
            .iter()
            .map(|h| h["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["claude".to_string()]);

        // The managed policy lists no plugins, so enabling one must be refused.
        let err = module
            .dispatch(
                &["plugin".to_string(), "enable".to_string()],
                &HashMap::new(),
                &["github-mcp".to_string()],
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("managed policy"), "{err}");
    }

    fn host_with(dir: &TempDir, secrets: &Arc<TestSecrets>, config: &str) -> Arc<TestHost> {
        Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::clone(secrets),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: config.as_bytes().to_vec(),
        })
    }

    async fn policy_snapshot(module: &AiSandboxModule) -> PolicySnapshot {
        let res = module
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        serde_json::from_slice(&res.json).unwrap()
    }

    const MANAGED_CFG: &str = "policy:\n  version: 1\n  network:\n    endpoints:\n      - host: api.github.com\n        port: 443\n        binaries: [\"/usr/bin/git\"]\n";

    #[tokio::test]
    async fn managed_marker_survives_a_missing_state_file() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let first = AiSandboxModule::new();
        first
            .init(host_with(&dir, &secrets, MANAGED_CFG))
            .await
            .unwrap();
        assert!(policy_snapshot(&first).await.allow_new_sandboxes);

        // Deleting the state file must not turn the machine back into an
        // unmanaged one, and the managed policy is no longer in config.
        std::fs::remove_file(dir.path().join("policy_state.json")).unwrap();
        let second = AiSandboxModule::new();
        second.init(host_with(&dir, &secrets, "")).await.unwrap();
        let snap = policy_snapshot(&second).await;
        assert!(!snap.allow_new_sandboxes);
        assert!(snap.managed);
        assert!(snap.deny_reason.unwrap().contains("managed policy"));
    }

    #[tokio::test]
    async fn corrupt_state_file_refuses_new_sandboxes_with_a_reason() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        std::fs::write(dir.path().join("policy_state.json"), b"{not json").unwrap();
        let module = test_module(&dir);
        module.init(host_with(&dir, &secrets, "")).await.unwrap();
        let snap = policy_snapshot(&module).await;
        assert!(!snap.allow_new_sandboxes);
        assert!(snap.deny_reason.unwrap().contains("unreadable"));
    }

    #[tokio::test]
    async fn unmanaged_mode_on_a_managed_machine_refuses_new_sandboxes() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let first = AiSandboxModule::new();
        first
            .init(host_with(&dir, &secrets, MANAGED_CFG))
            .await
            .unwrap();
        let second = AiSandboxModule::new();
        second
            .init(host_with(
                &dir,
                &secrets,
                &format!("mode: unmanaged\n{MANAGED_CFG}"),
            ))
            .await
            .unwrap();
        let snap = policy_snapshot(&second).await;
        assert!(!snap.allow_new_sandboxes);
        assert!(snap.deny_reason.unwrap().contains("unmanaged"));
    }

    #[tokio::test]
    async fn invalid_config_policy_refuses_instead_of_defaulting() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        // An unsupported managed policy version is a load failure: the module
        // does not start, so no sandbox can be created on defaults.
        let module = test_module(&dir);
        let err = module
            .init(host_with(&dir, &secrets, "policy:\n  version: 2\n"))
            .await
            .expect_err("version 2 managed policy must fail module load");
        assert!(err.to_string().contains("version"), "{err}");
    }

    #[tokio::test]
    async fn broken_overlay_denies_all_instead_of_serving_a_partial_policy() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let good = dir.path().join("good.yaml");
        let bad = dir.path().join("bad.yaml");
        std::fs::write(&good, "version: 1\n").unwrap();
        std::fs::write(&bad, "not: [valid\n").unwrap();
        let cfg = format!(
            "{MANAGED_CFG}local_overlays: [{}, {}]\n",
            yaml_path(&good),
            yaml_path(&bad)
        );
        let module = test_module(&dir);
        module.init(host_with(&dir, &secrets, &cfg)).await.unwrap();
        let snap = policy_snapshot(&module).await;
        assert!(!snap.allow_new_sandboxes);
        assert!(snap.deny_reason.unwrap().contains("rejected"));
        // A rejected overlay must not leave the earlier, looser policy live.
        assert!(snap.policy.network.endpoints.is_empty());
    }

    #[tokio::test]
    async fn uninstall_is_refused_on_a_managed_machine() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let module = test_module(&dir);
        module
            .init(host_with(&dir, &secrets, MANAGED_CFG))
            .await
            .unwrap();
        let err = module
            .dispatch(&["uninstall".to_string()], &HashMap::new(), &[])
            .await
            .expect_err("uninstall must be refused on a managed machine");
        assert!(err.to_string().contains("administrator"), "{err}");
        // The refusal happens before anything is stopped or removed.
        assert!(policy_snapshot(&module).await.allow_new_sandboxes);
    }

    /// Host whose license reports the given kill switches as set.
    struct FlagHost {
        inner: Arc<TestHost>,
        on: &'static [&'static str],
    }

    struct FlagLicense(&'static [&'static str]);
    impl penguin_sdk::LicenseChecker for FlagLicense {
        fn feature_enabled(&self, key: &str) -> bool {
            self.0.contains(&key)
        }
        fn tier(&self) -> String {
            String::new()
        }
    }

    impl HostServices for FlagHost {
        fn logger(&self) -> Arc<dyn Logger> {
            self.inner.logger()
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            self.inner.secrets()
        }
        fn license(&self) -> Arc<dyn penguin_sdk::LicenseChecker> {
            Arc::new(FlagLicense(self.on))
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            self.inner.metrics()
        }
        fn config(&self) -> Vec<u8> {
            self.inner.config()
        }
        fn data_dir(&self) -> PathBuf {
            self.inner.data_dir()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.inner.events()
        }
    }

    async fn module_with(
        dir: &TempDir,
        secrets: &Arc<TestSecrets>,
        config: &str,
    ) -> AiSandboxModule {
        let module = test_module(dir);
        module.init(host_with(dir, secrets, config)).await.unwrap();
        module
    }

    async fn ipc(module: &AiSandboxModule, req: IpcRequest) -> IpcResponse {
        let handler = RuntimeIpcHandler {
            rt: Arc::clone(module.rt().unwrap()),
        };
        handler.handle(test_owner_uid(), req).await
    }

    fn allow_any_pid_owner(module: &AiSandboxModule) {
        let rt = module.rt().unwrap();
        rt.any_pid_owner.store(true, Ordering::SeqCst);
    }

    fn register(id: &str, agent: &str) -> IpcRequest {
        IpcRequest::RegisterSandbox {
            sandbox_id: id.to_string(),
            agent: agent.to_string(),
            started_at: "2026-12-26T10:00:00Z".to_string(),
            pid: Some(std::process::id()),
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        }
    }

    #[tokio::test]
    async fn disable_mcp_isolation_is_honoured_only_on_an_unmanaged_machine() {
        for (config, enforced) in [
            ("policy:\n  version: 1\n  mcp_servers: [docs]\n", true),
            ("", false),
        ] {
            let dir = TempDir::new().unwrap();
            let module = test_module(&dir);
            module
                .init(Arc::new(FlagHost {
                    inner: host_with(&dir, &Arc::default(), config),
                    on: &[crate::flags::FLAG_DISABLE_MCP_ISOLATION],
                }))
                .await
                .unwrap();
            let resp = ipc(
                &module,
                IpcRequest::PlanMcpIsolation {
                    mode: crate::plugins::McpIsolationMode::Os,
                    extra_ro: Vec::new(),
                    extra_rw: Vec::new(),
                    ports: Vec::new(),
                    server: Some("docs".to_string()),
                },
            )
            .await;
            let IpcResponse::McpPlan { plan } = resp else {
                panic!("unexpected response: {resp:?}");
            };
            // The kill switch decides the requested mode. Nothing enforces the plan
            // yet, so `effective_enforced` is false in every case.
            let mode = if enforced {
                crate::plugins::McpIsolationMode::Os
            } else {
                crate::plugins::McpIsolationMode::Host
            };
            assert_eq!(plan.mode, mode, "{config:?}");
            assert!(!plan.effective_enforced, "{config:?}");
        }
        // Managed with no usable policy: no plan at all.
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "mode: managed\n").await;
        let resp = ipc(
            &module,
            IpcRequest::PlanMcpIsolation {
                mode: crate::plugins::McpIsolationMode::Os,
                extra_ro: Vec::new(),
                extra_rw: Vec::new(),
                ports: Vec::new(),
                server: Some("docs".to_string()),
            },
        )
        .await;
        assert!(
            matches!(&resp, IpcResponse::Error { message } if message.contains("missing")),
            "{resp:?}"
        );
    }

    #[tokio::test]
    async fn register_sandbox_refuses_disallowed_and_disabled_harnesses() {
        let dir = TempDir::new().unwrap();
        let module = module_with(
            &dir,
            &Arc::default(),
            "policy:\n  version: 1\n  harnesses: [claude, codex]\ndisabled_harnesses: [codex]\n",
        )
        .await;
        for (id, agent) in [("s-unlisted", "opencode"), ("s-disabled", "codex")] {
            let resp = ipc(&module, register(id, agent)).await;
            assert!(
                matches!(&resp, IpcResponse::Error { message } if message.contains("harness")),
                "{agent}: {resp:?}"
            );
        }
        let ok = ipc(&module, register("s-ok", " claude ")).await;
        assert!(matches!(ok, IpcResponse::Registered { .. }), "{ok:?}");

        let dir = TempDir::new().unwrap();
        let unmanaged = module_with(&dir, &Arc::default(), "disabled_harnesses: [codex]\n").await;
        let resp = ipc(&unmanaged, register("s-disabled", "codex")).await;
        assert!(matches!(resp, IpcResponse::Error { .. }), "{resp:?}");
    }

    /// Listing a plugin in the policy is not enough: without recorded install
    /// provenance its harness is never used on a managed machine.
    #[tokio::test]
    async fn managed_mode_ignores_plugins_the_policy_does_not_list() {
        let dir = TempDir::new().unwrap();
        let mut reg = PluginRegistry::load(dir.path()).unwrap();
        let manifest: PluginManifest = serde_json::from_str(
            r#"{"name":"p1","version":"1.0.0","kind":"harness",
                "harness":{"name":"custom-agent","display_name":"C","binary":"c"}}"#,
        )
        .unwrap();
        reg.install(
            manifest,
            "00".to_string(),
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
        .unwrap();
        reg.save(dir.path()).unwrap();

        for (config, listed) in [
            (
                "policy:\n  version: 1\n  harnesses: [custom-agent]\n",
                false,
            ),
            (
                "policy:\n  version: 1\n  harnesses: [custom-agent]\n  plugins: [p1]\n",
                false,
            ),
            (
                "policy:\n  version: 1\n  harnesses: [custom-agent]\n  plugins: [p1]\nallowed_plugins: []\n",
                false,
            ),
        ] {
            let module = module_with(&dir, &Arc::default(), config).await;
            let res = module
                .dispatch(
                    &["harness".to_string(), "list".to_string()],
                    &HashMap::new(),
                    &[],
                )
                .await
                .unwrap();
            let names = String::from_utf8(res.json).unwrap();
            assert_eq!(names.contains("custom-agent"), listed, "{config:?}");
        }
    }

    #[tokio::test]
    async fn unreadable_state_refuses_uninstall() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("policy_state.json"), b"{not json").unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        module
            .dispatch(&["uninstall".to_string()], &HashMap::new(), &[])
            .await
            .expect_err("uninstall must be refused when state is unreadable");
    }

    #[tokio::test]
    async fn health_and_status_report_why_sandboxes_are_refused() {
        let cases: [(&str, bool, &str); 4] = [
            ("mode: managed\n", false, "missing"),
            (
                "policy:\n  version: 1\n  filesystem:\n    deny: [\"/a/..\"]\n",
                false,
                "invalid",
            ),
            (
                "policy:\n  version: 1\nlocal_overlays: [\"/nonexistent-overlay\"]\n",
                false,
                "rejected",
            ),
            ("", true, "unreadable"),
        ];
        for (config, corrupt_state, needle) in cases {
            let dir = TempDir::new().unwrap();
            if corrupt_state {
                std::fs::write(dir.path().join("policy_state.json"), b"{not json").unwrap();
            }
            let config = format!(
                "{config}auto_install_runtime: false\nuser_socket_path: {}\n",
                yaml_path(&dir.path().join("s.sock"))
            );
            let module = module_with(&dir, &Arc::default(), &config).await;
            module.start().await.unwrap();
            let health = module.health().await;
            assert_eq!(health.level, HealthLevel::Degraded, "{needle}");
            assert!(
                health.message.contains(needle),
                "{needle}: {}",
                health.message
            );
            let status = module.status().await.unwrap();
            assert!(
                status
                    .detail
                    .get("deny_reason")
                    .is_some_and(|r| r.contains(needle)),
                "{needle}: {:?}",
                status.detail
            );
            assert_eq!(
                status.detail.get("managed").map(String::as_str),
                Some("true")
            );
            module.stop().await.unwrap();
        }
    }

    #[tokio::test]
    async fn legacy_credentials_mark_the_machine_managed_then_are_deleted() {
        for key in ["machine_credential", "pending_credential"] {
            let dir = TempDir::new().unwrap();
            let secrets = Arc::new(TestSecrets::default());
            secrets.set(key, b"old").await.unwrap();
            let module = module_with(&dir, &secrets, "").await;
            let snap = policy_snapshot(&module).await;
            assert!(snap.managed, "{key}");
            assert!(!snap.allow_new_sandboxes, "{key}");
            assert!(secrets.get(MANAGED_MARKER_KEY).await.is_ok(), "{key}");
            assert!(secrets.get(key).await.is_err(), "{key} must be deleted");
        }
    }

    #[tokio::test]
    async fn legacy_credential_survives_when_the_marker_cannot_be_written() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        secrets.set("machine_credential", b"old").await.unwrap();
        secrets.fail_set.store(true, Ordering::SeqCst);
        AiSandboxModule::new()
            .init(host_with(&dir, &secrets, ""))
            .await
            .expect_err("init must fail when the marker cannot be stored");
        assert!(secrets.get("machine_credential").await.is_ok());
    }

    #[tokio::test]
    async fn unmanaged_mode_with_a_policy_refuses_at_first_load() {
        let dir = TempDir::new().unwrap();
        let config = format!("mode: unmanaged\n{MANAGED_CFG}");
        let module = module_with(&dir, &Arc::default(), &config).await;
        let snap = policy_snapshot(&module).await;
        assert!(!snap.allow_new_sandboxes);
        assert!(snap.deny_reason.unwrap().contains("unmanaged"));
        assert!(snap.policy.network.endpoints.is_empty());
    }

    #[tokio::test]
    async fn emptied_config_never_serves_the_pre_overlay_policy() {
        for second_config in ["", "mode: unmanaged\n"] {
            let dir = TempDir::new().unwrap();
            let secrets = Arc::new(TestSecrets::default());
            let overlay = dir.path().join("narrow.yaml");
            std::fs::write(&overlay, "network:\n  endpoints: []\n").unwrap();
            let config = format!("{MANAGED_CFG}local_overlays: [{}]\n", yaml_path(&overlay));
            let first = module_with(&dir, &secrets, &config).await;
            assert!(
                policy_snapshot(&first)
                    .await
                    .policy
                    .network
                    .endpoints
                    .is_empty()
            );
            let second = module_with(&dir, &secrets, second_config).await;
            let snap = policy_snapshot(&second).await;
            assert!(!snap.allow_new_sandboxes);
            assert!(
                snap.policy.network.endpoints.is_empty(),
                "{second_config:?} served the pre-overlay policy"
            );
        }
    }

    #[tokio::test]
    async fn legacy_enrolled_state_keeps_the_machine_managed() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("policy_state.json"),
            br#"{"enrolled":true}"#,
        )
        .unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        let snap = policy_snapshot(&module).await;
        assert!(snap.managed);
        assert!(!snap.allow_new_sandboxes);
    }

    #[tokio::test]
    async fn last_good_policy_is_served_while_the_config_policy_is_invalid() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        module_with(&dir, &secrets, MANAGED_CFG).await;
        let bad = "policy:\n  version: 1\n  filesystem:\n    deny: [\"/a/..\"]\n";
        let module = module_with(&dir, &secrets, bad).await;
        let snap = policy_snapshot(&module).await;
        assert!(!snap.allow_new_sandboxes);
        assert_eq!(snap.policy.network.endpoints.len(), 1);
        assert_eq!(snap.policy.network.endpoints[0].host, "api.github.com");
    }

    fn audit(sandbox_id: &str, n: u32) -> IpcRequest {
        IpcRequest::RecordAudit {
            events: (0..n)
                .map(|i| AuditEvent {
                    event_id: format!("00000000-0000-4000-8000-{i:012}"),
                    occurred_at: "2026-12-26T10:00:00Z".to_string(),
                    sandbox_id: sandbox_id.to_string(),
                    host: None,
                    port: 443,
                    allowed: false,
                    reason: None,
                    binary_path: None,
                    matched_rule: None,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn failed_proxy_logins_are_counted_in_status_under_a_reserved_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        assert!(matches!(
            ipc(&module, register("unauthenticated", "claude")).await,
            IpcResponse::Error { .. }
        ));
        let reply = ipc(&module, register("s-auth", "claude")).await;
        let IpcResponse::Registered {
            egress_proxy_addr: address,
            ..
        } = reply
        else {
            panic!("{reply:?}");
        };
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(
            detail(&module, "proxy_auth_failures").await.as_deref(),
            Some("1")
        );
    }

    /// Starts a module with its socket inside `dir`.
    /// Registers `id`, returning why it was refused.
    async fn refusal(module: &AiSandboxModule, id: &str) -> Option<String> {
        match ipc(module, register(id, "claude")).await {
            IpcResponse::Registered { .. } => None,
            IpcResponse::Error { message } => Some(message),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn registration_is_refused_without_a_verified_runtime() {
        use crate::installer::test_runtime::{release_dir, seed};
        let dir = TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let module = module_with(&dir, &Arc::default(), "").await;
        assert_eq!(refusal(&module, "good").await, None);

        type Damage = fn(&std::path::Path);
        let damages: [(&str, Damage); 5] = [
            ("altered", |b| {
                std::fs::write(release_dir(b).join("runsc"), b"evil").unwrap()
            }),
            ("missing", |b| {
                std::fs::remove_file(release_dir(b).join("runsc")).unwrap()
            }),
            ("helper-gone", |b| {
                std::fs::remove_file(release_dir(b).join("gvisor-bin/helper")).unwrap();
            }),
            ("extra", |b| {
                std::fs::write(release_dir(b).join("gvisor-bin/extra"), b"x").unwrap()
            }),
            ("all-gone", |b| std::fs::remove_dir_all(b).unwrap()),
        ];
        for (id, damage) in damages {
            damage(&bin);
            let why = refusal(&module, id).await.unwrap_or_default();
            assert!(why.contains("runtime is not verified"), "{id}: {why:?}");
            assert!(
                module
                    .rt()
                    .unwrap()
                    .inventory
                    .lock()
                    .await
                    .get(id)
                    .is_none()
            );
            let _ = std::fs::remove_dir_all(&bin);
            seed(&bin);
            assert_eq!(refusal(&module, &format!("{id}-repaired")).await, None);
        }
        // The sandbox registered before the damage is left as it was.
        let rt = module.rt().unwrap();
        assert_eq!(
            rt.inventory.lock().await.get("good").unwrap().state,
            "running"
        );
        assert!(rt.proxies.lock().await.contains_key("good"));
    }

    #[tokio::test]
    async fn a_runtime_that_is_not_the_pinned_one_is_refused() {
        let dir = TempDir::new().unwrap();
        let mut module = test_module(&dir);
        if let Some(pin) = &mut module.test_pin {
            pin.archive_sha256 = "cd".repeat(32);
        }
        module
            .init(host_with(&dir, &Arc::default(), ""))
            .await
            .unwrap();
        assert!(refusal(&module, "a").await.is_some());
    }

    #[tokio::test]
    async fn the_runtime_is_hashed_again_only_after_a_change() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        let rt = module.rt().unwrap();
        // Just-written files are not trusted to keep their identity.
        assert!(rt.runtime.check().await.installed);
        assert!(rt.runtime.check().await.installed);
        assert_eq!(rt.runtime.full_checks.load(Ordering::SeqCst), 2);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(rt.runtime.check().await.installed);
        assert_eq!(refusal(&module, "a").await, None);
        assert!(rt.runtime.check().await.installed);
        assert_eq!(rt.runtime.full_checks.load(Ordering::SeqCst), 3);

        let runsc =
            crate::installer::test_runtime::release_dir(&dir.path().join("bin")).join("runsc");
        #[cfg(unix)]
        {
            // Same size, same modification time: only the change time differs.
            let modified = std::fs::metadata(&runsc).unwrap().modified().unwrap();
            std::fs::write(&runsc, b"runsc-BYTES").unwrap();
            let file = std::fs::File::options().write(true).open(&runsc).unwrap();
            file.set_modified(modified).unwrap();
            drop(file);
        }
        #[cfg(not(unix))]
        {
            // Windows Metadata has creation time rather than Unix ctime.
            std::fs::write(&runsc, b"runsc-BYTES-changed").unwrap();
        }
        assert!(!rt.runtime.check().await.installed);
        assert_eq!(rt.runtime.full_checks.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn status_and_health_use_the_last_check_and_wait_for_none() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        module.running.store(true, Ordering::SeqCst);
        let rt = module.rt().unwrap();
        assert_eq!(
            detail(&module, "gvisor_installed").await.as_deref(),
            Some("false"),
            "nothing was checked yet"
        );
        rt.runtime.check().await;
        let checks = rt.runtime.full_checks.load(Ordering::SeqCst);
        std::fs::write(
            crate::installer::test_runtime::release_dir(&dir.path().join("bin")).join("runsc"),
            b"evil",
        )
        .unwrap();

        // Another check is running: neither waits for it.
        let checking = Arc::clone(&rt.runtime.cache).lock_owned().await;
        let installed =
            tokio::time::timeout(Duration::from_secs(5), detail(&module, "gvisor_installed"))
                .await
                .expect("status waited for a runtime check");
        assert_eq!(installed.as_deref(), Some("true"));
        let health = tokio::time::timeout(Duration::from_secs(5), module.health())
            .await
            .expect("health waited for a runtime check");
        assert_eq!(health.level, HealthLevel::Healthy, "{}", health.message);
        assert_eq!(rt.runtime.full_checks.load(Ordering::SeqCst), checks);
        // A registration does wait for the answer.
        let registering = refusal(&module, "a");
        tokio::pin!(registering);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut registering)
                .await
                .is_err()
        );
        drop(checking);
        assert!(registering.await.is_some());
        assert_eq!(module.health().await.level, HealthLevel::Degraded);
    }

    #[tokio::test]
    async fn the_runtime_is_checked_when_the_module_starts() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let rt = module.rt().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !rt.runtime.last().installed {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("no check at start");
        module.stop().await.unwrap();
    }

    #[tokio::test]
    async fn a_runtime_check_holds_no_state_or_inventory_lock() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        let rt = module.rt().unwrap();
        let _state = rt.state.lock().await;
        let _inventory = rt.inventory.lock().await;
        let checked = tokio::time::timeout(Duration::from_secs(5), rt.runtime.check())
            .await
            .expect("the check waited for a module lock");
        assert!(checked.installed);
    }

    async fn started(dir: &TempDir, extra: &str) -> AiSandboxModule {
        let config = format!(
            "auto_install_runtime: false\nuser_socket_path: {}\n{extra}",
            yaml_path(&dir.path().join("s.sock"))
        );
        let module = module_with(dir, &Arc::default(), &config).await;
        module.start().await.unwrap();
        module
    }

    #[tokio::test]
    async fn health_says_when_the_ipc_server_cannot_accept() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let handler = RuntimeIpcHandler {
            rt: Arc::clone(module.rt().unwrap()),
        };
        handler.accept_state(Some("accept failed: too many open files".to_string()));
        let health = module.health().await;
        // Not unhealthy: the supervisor would restart the module for that.
        assert_eq!(health.level, HealthLevel::Degraded);
        assert!(health.message.contains("too many open files"));
        handler.accept_state(None);
        assert!(
            !module
                .health()
                .await
                .message
                .contains("too many open files")
        );
    }

    #[tokio::test]
    async fn health_says_when_filesystem_work_is_stuck() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let fs = Arc::clone(&module.rt().unwrap().fs);
        let (release, hung) = std::sync::mpsc::channel::<()>();
        // The pool's own deadline is seconds; do not wait it out twice.
        assert!(fs.run(1, move || hung.recv().is_ok()).await.is_none());
        let health = module.health().await;
        assert_eq!(health.level, HealthLevel::Degraded);
        assert!(health.message.contains("stuck"), "{}", health.message);
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn stop_ends_the_auto_install_it_started() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("u.sock");
        let config = format!("user_socket_path: {}\n", yaml_path(&sock));
        let module = test_module(&dir);
        module
            .init(host_with(&dir, &Arc::default(), &config))
            .await
            .unwrap();
        let lock = Arc::clone(&module.rt().unwrap().install_lock);
        // Another install is running, so the automatic one has to wait.
        let running = Arc::clone(&lock).lock_owned().await;
        module.start().await.unwrap();
        for _ in 0..100 {
            if Arc::strong_count(&lock) > 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let waiting = Arc::strong_count(&lock);
        // Well inside the deadline that would abort it.
        tokio::time::timeout(Duration::from_secs(5), module.stop())
            .await
            .expect("the install was not cancelled")
            .unwrap();
        // The runtime, this test and `running` are left.
        assert_eq!(Arc::strong_count(&lock), 3, "was {waiting}");
        assert_eq!(waiting, 4);
        drop(running);
    }

    #[tokio::test]
    async fn uninstall_waits_for_a_running_install() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let lock = Arc::clone(&module.rt().unwrap().install_lock);
        let running = lock.lock_owned().await;
        let path = ["uninstall".to_string()];
        let flags = HashMap::new();
        let uninstall = module.dispatch(&path, &flags, &[]);
        tokio::pin!(uninstall);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut uninstall)
                .await
                .is_err(),
            "uninstall did not wait"
        );
        drop(running);
        uninstall.await.unwrap();
    }

    #[tokio::test]
    async fn uninstall_leaves_the_module_running_while_it_waits() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let lock = Arc::clone(&module.rt().unwrap().install_lock);
        let running = lock.lock_owned().await;
        let (path, flags) = (["uninstall".to_string()], HashMap::new());
        let waited = tokio::time::timeout(
            Duration::from_millis(300),
            module.dispatch(&path, &flags, &[]),
        )
        .await;
        assert!(waited.is_err(), "uninstall did not wait");
        assert!(module.running.load(Ordering::SeqCst), "stopped too early");
        drop(running);
    }

    #[tokio::test]
    async fn a_failed_uninstall_leaves_the_module_running() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        // Not a directory, so nothing can be removed from it.
        if dir.path().join("bin").exists() {
            std::fs::remove_dir_all(dir.path().join("bin")).unwrap();
        }
        std::fs::write(dir.path().join("bin"), b"in the way").unwrap();
        let path = ["uninstall".to_string()];
        module
            .dispatch(&path, &HashMap::new(), &[])
            .await
            .expect_err("uninstall of a file succeeded");
        assert!(module.running.load(Ordering::SeqCst));
        assert!(!module.rt().unwrap().stopped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn uninstall_stops_the_module() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        module
            .dispatch(&["uninstall".to_string()], &HashMap::new(), &[])
            .await
            .unwrap();
        assert!(!module.running.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn setup_waits_for_a_running_install_and_uninstall_leaves_nothing() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let rt = module.rt().unwrap();
        let running = Arc::clone(&rt.install_lock).lock_owned().await;
        let (setup, flags) = (["setup".to_string()], HashMap::new());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(300),
                module.dispatch(&setup, &flags, &[])
            )
            .await
            .is_err(),
            "setup did not wait"
        );
        drop(running);
        module
            .dispatch(&["uninstall".to_string()], &flags, &[])
            .await
            .unwrap();
        assert!(!dir.path().join("bin").exists());
        assert!(!rt.runtime.last().installed);
    }

    #[tokio::test]
    async fn a_bad_stored_plugin_is_shown_in_status() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("plugins.json"),
            r#"{"plugins":{"broken":{"enabled":true}}}"#,
        )
        .unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        let warnings = detail(&module, "plugin_warnings").await.unwrap_or_default();
        assert!(warnings.starts_with("broken: "), "{warnings}");
    }

    #[tokio::test]
    async fn a_task_that_will_not_end_is_dropped_at_the_deadline() {
        let held = Arc::new(());
        let task_holds = Arc::clone(&held);
        let task = tokio::spawn(async move {
            let _held = task_holds;
            std::future::pending::<()>().await;
        });
        let joined = tokio::time::timeout(
            Duration::from_secs(5),
            join_within(vec![task], Duration::from_millis(100)),
        );
        joined.await.expect("join has no deadline");
        for _ in 0..100 {
            if Arc::strong_count(&held) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(Arc::strong_count(&held), 1);
    }

    /// The id changes hands while the old owner's request is in progress.
    #[tokio::test]
    async fn a_state_update_is_checked_and_applied_under_one_lock() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        proxy_of(ipc(&module, register("s-1", "claude")).await);
        let rt = Arc::clone(module.rt().unwrap());
        let proxies = rt.proxies.lock().await;
        let handler = RuntimeIpcHandler {
            rt: Arc::clone(&rt),
        };
        let update = tokio::spawn(async move {
            handler
                .handle(
                    test_owner_uid(),
                    IpcRequest::UpdateSandboxState {
                        sandbox_id: "s-1".to_string(),
                        state: "stopped".to_string(),
                    },
                )
                .await
        });
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        {
            let mut inv = rt.inventory.lock().await;
            let mut record = inv.get("s-1").unwrap().clone();
            record.owner_uid = Some(test_owner_uid() + 1);
            inv.upsert(record);
        }
        drop(proxies);
        let reply = update.await.unwrap();
        assert!(matches!(reply, IpcResponse::Error { .. }), "{reply:?}");
        assert_eq!(
            rt.inventory.lock().await.get("s-1").unwrap().state,
            "running"
        );
        assert!(rt.proxies.lock().await.contains_key("s-1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreachable_socket_makes_the_module_unhealthy() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = format!("allowed_uids: [{}]\n", test_owner_uid() + 1);
        let health = started(&dir, &config).await.health().await;
        assert_eq!(health.level, HealthLevel::Unhealthy);
        assert!(
            health.message.contains("cannot enter"),
            "{}",
            health.message
        );
    }

    /// A writer replacing a local file in place is seen half way. The last
    /// version that parsed keeps applying; a version that parses and is
    /// rejected does not get that grace.
    #[tokio::test]
    async fn a_local_file_caught_mid_write_keeps_the_last_good_version() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let good = "version: 1\nnetwork:\n  endpoints:\n    - host: a.example\n      port: 443\n";
        std::fs::write(&path, good).unwrap();
        let config = format!("local_policy_path: {}\n", yaml_path(&path));
        let module = module_with(&dir, &Arc::default(), &config).await;
        let hosts = |snap: &PolicySnapshot| snap.policy.network.endpoints.len();
        assert_eq!(hosts(&policy_snapshot(&module).await), 1);

        for partial in ["", "version: 1\nnetwork:\n  endpoints: [ {host: "] {
            std::fs::write(&path, partial).unwrap();
            let snap = policy_snapshot(&module).await;
            assert!(
                snap.allow_new_sandboxes,
                "{partial:?}: {:?}",
                snap.deny_reason
            );
            assert_eq!(hosts(&snap), 1, "{partial:?}");
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(hosts(&policy_snapshot(&module).await), 1);

        std::fs::write(&path, "version: 2\n").unwrap();
        let snap = policy_snapshot(&module).await;
        assert!(!snap.allow_new_sandboxes);
        assert_eq!(hosts(&snap), 0);
    }

    /// A read that hangs must not hang the async runtime with it.
    #[cfg(unix)]
    #[tokio::test]
    async fn policy_files_are_read_off_the_async_runtime() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let config = format!("local_policy_path: {}\n", yaml_path(&path));
        let module = module_with(&dir, &Arc::default(), &config).await;
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            drop(std::fs::OpenOptions::new().write(true).open(path));
        });
        let other_work = tokio::spawn(tokio::time::sleep(Duration::from_millis(50)));
        policy_snapshot(&module).await;
        assert!(other_work.is_finished(), "the runtime was blocked");
        writer.join().unwrap();
    }

    async fn ipc_as(module: &AiSandboxModule, uid: u32, req: IpcRequest) -> IpcResponse {
        let handler = RuntimeIpcHandler {
            rt: Arc::clone(module.rt().unwrap()),
        };
        handler.handle(uid, req).await
    }

    fn proxy_of(reply: IpcResponse) -> (String, String) {
        match reply {
            IpcResponse::Registered {
                egress_proxy_addr,
                proxy_token,
            } => (egress_proxy_addr, proxy_token),
            other => panic!("{other:?}"),
        }
    }

    async fn reads_eof(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> bool {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 64];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    async fn refuses_connections(address: &str) -> bool {
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(address).await.is_err() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn module_stop_closes_proxies_and_refuses_later_registration() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let (address, _) = proxy_of(ipc(&module, register("s-stop", "claude")).await);
        module.stop().await.unwrap();
        assert!(refuses_connections(&address).await);
        assert!(matches!(
            ipc(&module, register("s-late", "claude")).await,
            IpcResponse::Error { .. }
        ));
        let rt = module.rt().unwrap();
        assert!(rt.proxies.lock().await.is_empty());
        let inv = rt.inventory.lock().await;
        assert_eq!(inv.get("s-stop").unwrap().state, "stopping");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn module_stop_closes_open_ipc_connections() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let sock = dir.path().join("s.sock");
        let mut client = None;
        for _ in 0..100 {
            if let Ok(stream) = tokio::net::UnixStream::connect(&sock).await {
                client = Some(stream);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut client = client.expect("IPC server listening");
        tokio::time::sleep(Duration::from_millis(50)).await;
        module.stop().await.unwrap();
        assert!(reads_eof(&mut client).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_ipc_socket_that_cannot_be_bound_is_unhealthy() {
        let dir = TempDir::new().unwrap();
        // The socket path is a directory, so bind fails.
        let config = format!(
            "auto_install_runtime: false\nuser_socket_path: {}\n",
            yaml_path(dir.path())
        );
        let module = module_with(&dir, &Arc::default(), &config).await;
        module.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let health = module.health().await;
        assert_eq!(health.level, HealthLevel::Unhealthy, "{}", health.message);
        assert!(health.message.contains("IPC"), "{}", health.message);
    }

    #[tokio::test]
    async fn a_tightened_policy_file_closes_tunnels_without_any_client_poll() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let _held = upstream.accept().await;
            std::future::pending::<()>().await;
        });
        let dir = TempDir::new().unwrap();
        let policy = dir.path().join("policy.yaml");
        std::fs::write(
            &policy,
            format!(
                "version: 1\nnetwork:\n  endpoints:\n    - host: 127.0.0.1\n      port: {}\n      allow_private: true\n",
                up.port()
            ),
        )
        .unwrap();
        let module = started(
            &dir,
            &format!("local_policy_path: {}\n", yaml_path(&policy)),
        )
        .await;
        let (address, token) = proxy_of(ipc(&module, register("s-tight", "claude")).await);
        let mut client = tokio::net::TcpStream::connect(&address).await.unwrap();
        client
            .write_all(
                format!("CONNECT {up} HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        std::fs::write(&policy, "version: 1\n").unwrap();
        assert!(reads_eof(&mut client).await);
    }

    #[tokio::test]
    async fn stop_ids_are_only_shown_to_their_owner() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        ipc(&module, register("s-mine", "claude")).await;
        module
            .dispatch(
                &["stop".to_string()],
                &HashMap::new(),
                &["s-mine".to_string()],
            )
            .await
            .unwrap();
        for (uid, expected) in [(test_owner_uid(), 1), (test_owner_uid() + 1, 0)] {
            let reply = ipc_as(&module, uid, IpcRequest::GetPolicy).await;
            let IpcResponse::Policy { snapshot } = reply else {
                panic!("{reply:?}");
            };
            assert_eq!(snapshot.stop_sandbox_ids.len(), expected, "uid {uid}");
        }
    }

    /// A registration of `id` naming the process `pid`.
    #[cfg(unix)]
    fn register_pid(id: &str, pid: u32) -> IpcRequest {
        IpcRequest::RegisterSandbox {
            sandbox_id: id.to_string(),
            agent: "claude".to_string(),
            started_at: "2026-12-26T10:00:00Z".to_string(),
            pid: Some(pid),
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        }
    }

    #[cfg(unix)]
    async fn stop_ids(module: &AiSandboxModule) -> Vec<String> {
        match ipc(module, IpcRequest::GetPolicy).await {
            IpcResponse::Policy { snapshot } => snapshot.stop_sandbox_ids,
            other => panic!("{other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_sandbox_pid_must_be_a_live_process_of_the_caller() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let refused = |reply: IpcResponse| match reply {
            IpcResponse::Error { message } => message,
            other => panic!("{other:?}"),
        };
        // This process is not the other user's.
        let other = test_owner_uid() + 1;
        let why = refused(ipc_as(&module, other, register("s-theirs", "claude")).await);
        assert!(why.contains("another user"), "{why}");
        // Ended but not yet waited for.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let stat = format!("/proc/{}/stat", child.id());
        while !std::fs::read_to_string(&stat).unwrap().contains(") Z ") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let why = refused(ipc(&module, register_pid("s-zombie", child.id())).await);
        assert!(why.contains("running process"), "{why}");
        child.wait().unwrap();
    }

    /// The process a sandbox was registered with can end while the sandbox
    /// does not, so its owner is still told to stop it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_reaped_sandbox_is_told_to_stop_until_its_owner_confirms() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let mut agent = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        proxy_of(ipc(&module, register_pid("s-gone", agent.id())).await);
        assert!(stop_ids(&module).await.is_empty());
        agent.kill().unwrap();
        agent.wait().unwrap();
        // A registration reaps.
        proxy_of(ipc(&module, register("s-next", "claude")).await);
        assert_eq!(stop_ids(&module).await, ["s-gone"]);
        // Still alive after all: it cannot resume, and stays listed.
        let update = |state: &str| IpcRequest::UpdateSandboxState {
            sandbox_id: "s-gone".to_string(),
            state: state.to_string(),
        };
        let reply = ipc(&module, update("running")).await;
        assert!(matches!(reply, IpcResponse::Error { .. }), "{reply:?}");
        assert_eq!(stop_ids(&module).await, ["s-gone"]);
        // Another user cannot take the id, and with it the request, away.
        allow_any_pid_owner(&module);
        let other = test_owner_uid() + 1;
        let reply = ipc_as(&module, other, register("s-gone", "claude")).await;
        assert!(matches!(reply, IpcResponse::Error { .. }), "{reply:?}");
        let reply = ipc(&module, update("stopped")).await;
        assert!(matches!(reply, IpcResponse::Ok { .. }), "{reply:?}");
        assert!(stop_ids(&module).await.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn crashed_sandboxes_do_not_lock_their_owner_out() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let mut agent = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let with_pid = |id: &str, pid: Option<u32>| IpcRequest::RegisterSandbox {
            sandbox_id: id.to_string(),
            agent: "claude".to_string(),
            started_at: "2026-12-26T10:00:00Z".to_string(),
            pid,
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        };
        proxy_of(ipc(&module, register("s-alive", "claude")).await);
        for n in 1..MAX_SANDBOXES_PER_UID {
            proxy_of(ipc(&module, with_pid(&format!("s-{n}"), Some(agent.id()))).await);
        }
        // While the processes live, the cap holds.
        assert!(matches!(
            ipc(&module, register("s-over", "claude")).await,
            IpcResponse::Error { .. }
        ));

        agent.kill().unwrap();
        agent.wait().unwrap();
        proxy_of(ipc(&module, register("s-over", "claude")).await);

        let rt = module.rt().unwrap();
        let inv = rt.inventory.lock().await;
        assert_eq!(inv.get("s-1").unwrap().state, "stopped");
        assert_eq!(inv.get("s-alive").unwrap().state, "running");
        let proxies = rt.proxies.lock().await;
        assert!(!proxies.contains_key("s-1"), "a dead sandbox keeps a proxy");
        assert!(proxies.contains_key("s-alive"));
    }

    /// The system does not hand out a chosen pid, so reuse is arranged by
    /// changing the recorded start time instead.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_reused_pid_is_not_taken_for_the_registered_process() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        proxy_of(ipc(&module, register("s-pid", "claude")).await);
        let rt = module.rt().unwrap();
        let started = rt.inventory.lock().await.get("s-pid").unwrap().pid_started;
        let own = crate::store::inspect_process(std::process::id()).and_then(|p| p.started);
        assert_eq!(started, own);
        assert!(started.is_some());

        reap_ended(rt).await;
        assert!(rt.proxies.lock().await.contains_key("s-pid"));
        {
            let mut inv = rt.inventory.lock().await;
            let mut record = inv.get("s-pid").unwrap().clone();
            record.pid_started = started.map(|t| t + 1);
            inv.upsert(record);
        }
        reap_ended(rt).await;
        assert_eq!(
            rt.inventory.lock().await.get("s-pid").unwrap().state,
            "stopped"
        );
        assert!(!rt.proxies.lock().await.contains_key("s-pid"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn registration_needs_a_process_the_daemon_can_see() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let mut ended = std::process::Command::new("true").spawn().unwrap();
        ended.wait().unwrap();
        for pid in [None, Some(0), Some(u32::MAX), Some(ended.id())] {
            let resp = ipc(
                &module,
                IpcRequest::RegisterSandbox {
                    sandbox_id: "s-1".to_string(),
                    agent: "claude".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid,
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
            .await;
            assert!(matches!(resp, IpcResponse::Error { .. }), "pid {pid:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_module_hands_its_budget_to_proxies() {
        use tokio::io::AsyncReadExt;
        let dir = TempDir::new().unwrap();
        let mut module = test_module(&dir);
        module.test_budget = Some(FdBudget::new(4, 0, 0));
        let config = "audit_queue_capacity: 8\n";
        let host = host_with(&dir, &Arc::default(), config);
        module.init(host).await.unwrap();
        let (address, _) = proxy_of(ipc(&module, register("s-1", "claude")).await);
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte)).await;
        assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
    }

    /// A plugin host fetches these before `init`; a flag missing here would
    /// be unknown when `start` reads it.
    #[test]
    fn the_module_names_every_flag_it_reads() {
        let named = AiSandboxModule::new().feature_flags();
        for key in ResolvedFlags::default().as_map().keys() {
            assert!(named.contains(&key.as_str()), "{key}");
        }
    }

    #[tokio::test]
    async fn a_policy_file_is_watched_while_no_sandbox_runs() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("local.yaml");
        std::fs::write(&path, "version: 1\n").unwrap();
        let file = path.display().to_string();
        let config = format!(
            "auto_install_runtime: false\nlocal_policy_path: {}\n\
             user_socket_path: {}\n",
            yaml_path(&path),
            yaml_path(&dir.path().join("s.sock"))
        );
        let module = module_with(&dir, &Arc::default(), &config).await;
        module.start().await.unwrap();
        let broken = || module.rt().unwrap().local_files.is_broken(&file);
        // The first poll keeps a good version, the next one sees it broken.
        tokio::time::sleep(POLICY_REFRESH_INTERVAL * 2).await;
        std::fs::write(&path, "{").unwrap();
        tokio::time::sleep(POLICY_REFRESH_INTERVAL * 2).await;
        assert!(broken());
        module.stop().await.unwrap();
    }

    /// A read that hangs, here a pipe nobody writes, must not hold the runtime.
    #[cfg(unix)]
    #[tokio::test]
    async fn policy_check_reads_off_the_runtime() {
        let dir = TempDir::new().unwrap();
        let pipe = dir.path().join("overlay.yaml");
        nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let config = format!("local_overlays: [{}]\n", yaml_path(&pipe));
        let module = module_with(&dir, &Arc::default(), &config).await;
        // Ends the read after the deadline of the bounded reads.
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(8));
            std::fs::write(&pipe, "version: 1\n").unwrap();
        });
        let command = ["policy".to_string(), "check".to_string()];
        let result = module
            .dispatch(&command, &HashMap::new(), &[])
            .await
            .unwrap();
        assert!(
            result.output.contains("did not finish"),
            "{}",
            result.output
        );
        writer.join().unwrap();
    }

    /// Both ways into the queue count an event against the sandbox's owner.
    #[tokio::test]
    async fn audit_events_are_bounded_by_their_owner() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        allow_any_pid_owner(&module);
        let other = test_owner_uid() + 1;
        proxy_of(ipc(&module, register("s-mine", "claude")).await);
        proxy_of(ipc_as(&module, other, register("s-loud", "claude")).await);
        ipc(&module, audit("s-mine", 2)).await;
        let rt = module.rt().unwrap();
        let queued = async |id: &str| {
            let (events, _) = rt.audit_queue.lock().await.peek_batch();
            events.iter().filter(|e| e.sandbox_id == id).count()
        };
        // Over the socket.
        ipc_as(&module, other, audit("s-loud", 30)).await;
        assert_eq!(queued("s-mine").await, 2);
        assert!(queued("s-loud").await <= 6);
        // From the proxy.
        let IpcRequest::RecordAudit { events } = audit("s-loud", 30) else {
            unreachable!()
        };
        for event in events {
            record_proxy_event(rt, event).await;
        }
        assert_eq!(queued("s-mine").await, 2);
        assert!(queued("s-loud").await <= 6);
    }

    #[tokio::test]
    async fn queued_events_keep_their_owner_across_a_restart() {
        let dir = TempDir::new().unwrap();
        let config = "audit_queue_capacity: 8\n";
        let first = module_with(&dir, &Arc::default(), config).await;
        proxy_of(ipc(&first, register("s-loud", "claude")).await);
        ipc(&first, audit("s-loud", 6)).await;
        drop(first);
        let second = module_with(&dir, &Arc::default(), config).await;
        ipc(&second, audit("s-loud", 2)).await;
        let queued = second.rt().unwrap().audit_queue.lock().await.len();
        assert!(queued <= 6, "{queued}");
    }

    /// The watcher and the automatic install both want to know at start.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_start_hashes_an_installed_runtime_once() {
        let dir = TempDir::new().unwrap();
        let module = test_module(&dir);
        // Old enough for an answer to be kept.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let config = format!(
            "user_socket_path: {}\n",
            yaml_path(&dir.path().join("s.sock"))
        );
        let host = host_with(&dir, &Arc::default(), &config);
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        // Whichever of the two asks first, the other must use its answer.
        assert!(rt.runtime.check().await.installed);
        module.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(rt.runtime.full_checks.load(Ordering::SeqCst), 1);
        module.stop().await.unwrap();
    }

    /// `setup` installs from a directory of assets and reports what the
    /// module's own check then says, not what was remembered before.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn setup_installs_and_refreshes_the_check() {
        use crate::installer::test_runtime::{RUNSC, pack};
        let dir = TempDir::new().unwrap();
        let assets = dir.path().join("assets");
        std::fs::create_dir(&assets).unwrap();
        let archive = pack(RUNSC);
        std::fs::write(assets.join("gvisor.tar.bz2"), &archive).unwrap();
        let mut module = AiSandboxModule::new();
        module.test_pin = Some(crate::runtime_check::Pin::linux(
            "release-test",
            file_sha256(&assets.join("gvisor.tar.bz2")).unwrap(),
        ));
        let config = format!(
            "runtime_asset_dir: {}\nauto_install_runtime: false\n",
            yaml_path(&assets)
        );
        let host = host_with(&dir, &Arc::default(), &config);
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        assert!(!rt.runtime.check().await.installed);
        let setup = ["setup".to_string()];
        let result = module.dispatch(&setup, &HashMap::new(), &[]).await;
        assert_eq!(result.unwrap().exit_code, 0);
        assert!(rt.runtime.last().installed);
    }

    /// A host whose auto-install kill switch can be set while it runs.
    #[cfg(target_os = "linux")]
    struct SwitchedHost(Arc<TestHost>, Arc<AtomicBool>);

    #[cfg(target_os = "linux")]
    struct SwitchedLicense(Arc<AtomicBool>);

    /// The switch as a license that has not answered for it yet.
    #[cfg(target_os = "linux")]
    struct UnfetchedHost(Arc<TestHost>, Arc<AtomicBool>);

    #[cfg(target_os = "linux")]
    impl penguin_sdk::LicenseChecker for SwitchedLicense {
        fn feature_enabled(&self, key: &str) -> bool {
            key == "ai-sandbox.disable-auto-install" && self.0.load(Ordering::SeqCst)
        }
        fn tier(&self) -> String {
            String::new()
        }
    }

    #[cfg(target_os = "linux")]
    impl HostServices for SwitchedHost {
        fn logger(&self) -> Arc<dyn Logger> {
            self.0.logger()
        }
        fn data_dir(&self) -> PathBuf {
            self.0.data_dir()
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            self.0.secrets()
        }
        fn license(&self) -> Arc<dyn penguin_sdk::LicenseChecker> {
            Arc::new(SwitchedLicense(Arc::clone(&self.1)))
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            self.0.metrics()
        }
        fn config(&self) -> Vec<u8> {
            self.0.config()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.0.events()
        }
    }

    #[cfg(target_os = "linux")]
    struct UnfetchedLicense(Arc<AtomicBool>);

    #[cfg(target_os = "linux")]
    impl penguin_sdk::LicenseChecker for UnfetchedLicense {
        fn feature_enabled(&self, _key: &str) -> bool {
            false
        }
        fn cached_feature(&self, key: &str) -> Option<bool> {
            let waiting = key == FLAG_DISABLE_AUTO_INSTALL && self.0.load(Ordering::SeqCst);
            (!waiting).then_some(false)
        }
        fn tier(&self) -> String {
            String::new()
        }
    }

    #[cfg(target_os = "linux")]
    impl HostServices for UnfetchedHost {
        fn logger(&self) -> Arc<dyn Logger> {
            self.0.logger()
        }
        fn data_dir(&self) -> PathBuf {
            self.0.data_dir()
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            self.0.secrets()
        }
        fn license(&self) -> Arc<dyn penguin_sdk::LicenseChecker> {
            Arc::new(UnfetchedLicense(Arc::clone(&self.1)))
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            self.0.metrics()
        }
        fn config(&self) -> Vec<u8> {
            self.0.config()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.0.events()
        }
    }

    /// A started module whose assets are not there yet, so that the automatic
    /// install fails, with its kill switch and where the archive belongs.
    #[cfg(target_os = "linux")]
    async fn failing_auto_install<H: HostServices + 'static>(
        dir: &TempDir,
        off_at_start: bool,
        wrap: fn(Arc<TestHost>, Arc<AtomicBool>) -> H,
    ) -> (AiSandboxModule, Arc<AtomicBool>, PathBuf, Vec<u8>) {
        use crate::installer::test_runtime::{RUNSC, pack};
        let assets = dir.path().join("assets");
        std::fs::create_dir(&assets).unwrap();
        let archive = pack(RUNSC);
        let at = assets.join("gvisor.tar.bz2");
        std::fs::write(&at, &archive).unwrap();
        let mut module = AiSandboxModule::new();
        module.test_pin = Some(crate::runtime_check::Pin::linux(
            "release-test",
            file_sha256(&at).unwrap(),
        ));
        module.test_retry = Some(Duration::from_millis(50));
        std::fs::remove_file(&at).unwrap();
        let config = format!(
            "runtime_asset_dir: {}\nuser_socket_path: {}\n",
            yaml_path(&assets),
            yaml_path(&dir.path().join("s.sock"))
        );
        let off = Arc::new(AtomicBool::new(off_at_start));
        let inner = host_with(dir, &Arc::default(), &config);
        let host = Arc::new(wrap(inner, Arc::clone(&off)));
        module.init(host).await.unwrap();
        module.start().await.unwrap();
        // Long enough for the first attempts to fail.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!module.rt().unwrap().runtime.last().installed);
        (module, off, at, archive)
    }

    #[cfg(target_os = "linux")]
    async fn installed_within(module: &AiSandboxModule, limit: Duration) -> bool {
        let installed = async {
            while !module.rt().unwrap().runtime.last().installed {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(limit, installed).await.is_ok()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn auto_install_tries_again_while_the_module_runs() {
        let dir = TempDir::new().unwrap();
        let (module, _off, at, archive) = failing_auto_install(&dir, false, SwitchedHost).await;
        std::fs::write(&at, archive).unwrap();
        // Past the floor under repeated runtime checks.
        assert!(installed_within(&module, Duration::from_secs(30)).await);
        module.stop().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_kill_switch_ends_the_auto_install_retries() {
        let dir = TempDir::new().unwrap();
        let (module, off, at, archive) = failing_auto_install(&dir, false, SwitchedHost).await;
        off.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        std::fs::write(&at, archive).unwrap();
        assert!(!installed_within(&module, Duration::from_secs(8)).await);
        module.stop().await.unwrap();
    }

    /// A switch that is set, or not known, when the module starts.
    #[cfg(target_os = "linux")]
    async fn installs_once_the_switch_allows<H: HostServices + 'static>(
        wrap: fn(Arc<TestHost>, Arc<AtomicBool>) -> H,
    ) {
        let dir = TempDir::new().unwrap();
        let (module, off, at, archive) = failing_auto_install(&dir, true, wrap).await;
        std::fs::write(&at, archive).unwrap();
        assert!(!installed_within(&module, Duration::from_secs(1)).await);
        off.store(false, Ordering::SeqCst);
        assert!(installed_within(&module, Duration::from_secs(30)).await);
        module.stop().await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn auto_install_starts_once_a_set_switch_is_cleared() {
        installs_once_the_switch_allows(SwitchedHost).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn auto_install_starts_once_a_late_switch_arrives() {
        installs_once_the_switch_allows(UnfetchedHost).await;
    }

    #[test]
    fn the_switch_state_is_logged_once_per_change() {
        let mut last = Some(false);
        let seen = [Some(false), None, None, Some(true), Some(true), Some(false)];
        let lines: Vec<_> = seen
            .into_iter()
            .map(|switch| switch_change(&mut last, switch).is_some())
            .collect();
        assert_eq!(lines, [false, true, false, true, false, true]);
    }

    #[test]
    fn auto_install_waits_longer_each_time_up_to_a_limit() {
        assert_eq!(next_retry(INSTALL_RETRY), INSTALL_RETRY * 2);
        assert_eq!(next_retry(INSTALL_RETRY_MAX), INSTALL_RETRY_MAX);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_default_runtime_directory_is_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for configured in [false, true] {
            let dir = TempDir::new().unwrap();
            let bin = dir.path().join("bin");
            let module = test_module(&dir);
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
            // The test host's data directory holds `bin`, the default.
            let config = match configured {
                true => format!("runtime_bin_dir: {}\n", yaml_path(&bin)),
                false => String::new(),
            };
            let host = host_with(&dir, &Arc::default(), &config);
            module.init(host).await.unwrap();
            let status = module.rt().unwrap().runtime.check().await;
            if configured {
                assert_eq!(mode(&bin), 0o777);
                let command = format!("run: chmod go-w '{}'", bin.display());
                let note = status.note.unwrap_or_default();
                assert!(note.contains(&command), "{note}");
            } else {
                assert_eq!(mode(&bin), 0o755);
                assert!(status.installed, "{status:?}");
            }
        }
    }

    #[tokio::test]
    async fn each_uid_has_a_sandbox_cap() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        for n in 0..MAX_SANDBOXES_PER_UID {
            proxy_of(ipc(&module, register(&format!("s-{n}"), "claude")).await);
        }
        assert!(matches!(
            ipc(&module, register("s-over", "claude")).await,
            IpcResponse::Error { .. }
        ));
        allow_any_pid_owner(&module);
        proxy_of(ipc_as(&module, test_owner_uid() + 1, register("s-other", "claude")).await);
    }

    #[tokio::test]
    async fn register_refuses_a_bad_started_at() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        for started_at in ["", "yesterday", "2026-12-26T10:00:00Z\nforged"] {
            let reply = ipc(
                &module,
                IpcRequest::RegisterSandbox {
                    sandbox_id: "s-time".to_string(),
                    agent: "claude".to_string(),
                    started_at: started_at.to_string(),
                    pid: Some(std::process::id()),
                    name: None,
                    workdir: None,
                    orca: None,
                    gshell_version: None,
                    guest_fingerprint: None,
                    features: Vec::new(),
                },
            )
            .await;
            assert!(matches!(reply, IpcResponse::Error { .. }), "{started_at:?}");
        }
    }

    #[tokio::test]
    async fn managed_mode_without_a_policy_refuses_registration() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "mode: managed\n").await;
        assert!(matches!(
            ipc(&module, register("s-new", "claude")).await,
            IpcResponse::Error { .. }
        ));
    }

    #[tokio::test]
    async fn records_left_running_are_stopping_after_a_restart() {
        let dir = TempDir::new().unwrap();
        {
            let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
            proxy_of(ipc(&module, register("s-left", "claude")).await);
        }
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let inv = module.rt().unwrap().inventory.lock().await;
        assert_eq!(inv.get("s-left").unwrap().state, "stopping");
        assert!(inv.get("s-left").unwrap().pending_stop);
    }

    #[tokio::test]
    async fn a_refusing_policy_refuses_registration_of_an_allowed_harness() {
        // Unmanaged, so the harness itself is allowed: only the refusal of new
        // sandboxes stands in the way.
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "local_policy_path: /nonexistent\n").await;
        let reply = ipc(&module, register("s-new", "claude")).await;
        let IpcResponse::Error { message } = reply else {
            panic!("{reply:?}");
        };
        assert!(message.contains("invalid"), "{message}");
    }

    #[tokio::test]
    async fn a_sandbox_reported_stopped_loses_its_proxy_and_a_stopping_one_cannot_resume() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 8\n").await;
        let update = |state: &str| IpcRequest::UpdateSandboxState {
            sandbox_id: "s-end".to_string(),
            state: state.to_string(),
        };
        let (address, _) = proxy_of(ipc(&module, register("s-end", "claude")).await);
        assert!(matches!(
            ipc(&module, update("stopped")).await,
            IpcResponse::Ok { .. }
        ));
        assert!(refuses_connections(&address).await);

        proxy_of(ipc(&module, register("s-end", "claude")).await);
        module
            .dispatch(
                &["stop".to_string()],
                &HashMap::new(),
                &["s-end".to_string()],
            )
            .await
            .unwrap();
        assert!(matches!(
            ipc(&module, update("running")).await,
            IpcResponse::Error { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_check_takes_home_from_the_kernel_not_the_client() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let uid = nix::unistd::geteuid();
        let real_home = nix::unistd::User::from_uid(uid)
            .unwrap()
            .unwrap()
            .dir
            .canonicalize()
            .unwrap();
        // Read-write for the whole real home, but its ~/.ssh is denied.
        let policy = root.join("policy.yaml");
        let yaml = format!(
            "version: 1\nfilesystem:\n  read_write: [{}]\n  deny: [\"~/.ssh\"]\n",
            yaml_path(&real_home)
        );
        std::fs::write(&policy, yaml).unwrap();
        let config = format!("local_policy_path: {}\n", yaml_path(&policy));
        let module = module_with(&dir, &Arc::default(), &config).await;
        let handler = RuntimeIpcHandler {
            rt: Arc::clone(module.rt().unwrap()),
        };
        let check = |peer: u32, path: std::path::PathBuf| {
            let handler = &handler;
            async move {
                let request = IpcRequest::CheckFsAccess {
                    path: path.display().to_string(),
                };
                match handler.handle(peer, request).await {
                    IpcResponse::FsDecision { access, .. } => access,
                    other => panic!("no decision: {other:?}"),
                }
            }
        };
        // Positive control: the kernel's home is used, so the grant applies.
        assert_eq!(
            check(uid.as_raw(), real_home.join("notes.txt")).await,
            "read_write"
        );
        // The deny is matched against the same home, so ~/.ssh is refused.
        assert_eq!(
            check(uid.as_raw(), real_home.join(".ssh/config")).await,
            "deny"
        );
        // A peer with no passwd entry has no home, so every check is refused.
        assert_eq!(
            check(4_000_000_000, real_home.join("notes.txt")).await,
            "deny"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_check_reports_the_resolved_path() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("work/real")).unwrap();
        std::os::unix::fs::symlink(root.join("work/real"), root.join("work/link")).unwrap();
        let policy = root.join("policy.yaml");
        let yaml = format!(
            "version: 1\nfilesystem:\n  read_only: [{}]\n",
            yaml_path(&root.join("work"))
        );
        std::fs::write(&policy, yaml).unwrap();
        let config = format!("local_policy_path: {}\n", yaml_path(&policy));
        let module = module_with(&dir, &Arc::default(), &config).await;
        for (rel, access, resolved) in [
            ("work/link/f", "read_only", Some(root.join("work/real/f"))),
            ("elsewhere", "none", None),
        ] {
            let request = IpcRequest::CheckFsAccess {
                path: root.join(rel).display().to_string(),
            };
            let IpcResponse::FsDecision {
                access: got,
                resolved_path,
            } = ipc(&module, request).await
            else {
                panic!("no decision");
            };
            assert_eq!(got, access, "{rel}");
            assert_eq!(resolved_path.map(PathBuf::from), resolved, "{rel}");
        }
    }

    #[tokio::test]
    async fn managed_mode_ignores_plugin_harnesses_without_provenance() {
        for (policy, listed) in [
            (
                "policy:\n  version: 1\n  harnesses: [claude, custom]\n  plugins: [p]\n",
                false,
            ),
            ("plugins_enabled: true\n", true),
        ] {
            let dir = TempDir::new().unwrap();
            let module = module_with(&dir, &Arc::default(), policy).await;
            let manifest = dir.path().join("plugin.json");
            std::fs::write(
                &manifest,
                r#"{"name":"p","version":"1.0.0","kind":"harness",
                    "harness":{"name":"custom","display_name":"C","binary":"custom"}}"#,
            )
            .unwrap();
            let args = [manifest.display().to_string()];
            module
                .dispatch(
                    &["plugin".to_string(), "install".to_string()],
                    &HashMap::new(),
                    &args,
                )
                .await
                .unwrap();
            let res = module
                .dispatch(
                    &["harness".to_string(), "list".to_string()],
                    &HashMap::new(),
                    &[],
                )
                .await
                .unwrap();
            let json = String::from_utf8(res.json).unwrap();
            assert_eq!(json.contains("\"binary\": \"custom\""), listed, "{json}");
            assert_eq!(detail(&module, "plugin_harnesses").await.is_some(), !listed);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_plans_expand_tilde_with_the_requesting_users_home_or_refuse() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "mcp_isolation_mode: os\n").await;
        let plan = || IpcRequest::PlanMcpIsolation {
            mode: crate::plugins::McpIsolationMode::Os,
            extra_ro: vec!["~/penguin-test-data".to_string()],
            extra_rw: Vec::new(),
            ports: Vec::new(),
            server: None,
        };
        let uid = nix::unistd::geteuid();
        let home = nix::unistd::User::from_uid(uid).unwrap().unwrap().dir;
        let reply = ipc_as(&module, uid.as_raw(), plan()).await;
        let IpcResponse::McpPlan { plan: planned } = reply else {
            panic!("{reply:?}");
        };
        let expected = home.canonicalize().unwrap().join("penguin-test-data");
        assert!(planned.path_rules.iter().any(|r| r.path == expected));
        // Nobody has this UID, so there is no home to expand with.
        let reply = ipc_as(&module, 4_000_000_000, plan()).await;
        assert!(matches!(reply, IpcResponse::Error { .. }), "{reply:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_plans_on_a_managed_machine_are_held_to_the_policy() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let config = format!(
            "policy:\n  version: 1\n  mcp_servers: [docs]\n  filesystem:\n    read_write: [{}]\n",
            yaml_path(&work)
        );
        let module = module_with(&dir, &Arc::default(), &config).await;
        let plan = |rw: &std::path::Path, server: Option<&str>| IpcRequest::PlanMcpIsolation {
            mode: crate::plugins::McpIsolationMode::Os,
            extra_ro: Vec::new(),
            extra_rw: vec![rw.display().to_string()],
            ports: Vec::new(),
            server: server.map(str::to_string),
        };
        let uid = test_owner_uid();
        let reply = ipc_as(&module, uid, plan(&work, Some("docs"))).await;
        assert!(matches!(reply, IpcResponse::McpPlan { .. }), "{reply:?}");
        for request in [
            plan(&base, Some("docs")),
            plan(&work, Some("other")),
            plan(&work, None),
        ] {
            let reply = ipc_as(&module, uid, request).await;
            assert!(matches!(reply, IpcResponse::Error { .. }), "{reply:?}");
        }
    }

    #[tokio::test]
    async fn a_managed_policy_with_a_relative_path_is_refused_by_name() {
        for (path, needle) in [("work", "absolute"), ("/a/..", "'..'")] {
            let dir = TempDir::new().unwrap();
            let config =
                format!("policy:\n  version: 1\n  filesystem:\n    read_write: [\"{path}\"]\n");
            let module = module_with(&dir, &Arc::default(), &config).await;
            let snap = policy_snapshot(&module).await;
            assert!(!snap.allow_new_sandboxes);
            let reason = snap.deny_reason.unwrap();
            assert!(reason.contains(path) && reason.contains(needle), "{reason}");
            assert!(snap.policy.filesystem.read_write.is_empty());
        }
    }

    #[tokio::test]
    async fn status_reports_the_audit_dropped_count() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_capacity: 1\n").await;
        ipc(&module, register("s-audit", "claude")).await;
        assert!(matches!(
            ipc(&module, audit("s-audit", 3)).await,
            IpcResponse::Ok { .. }
        ));
        let status = module.status().await.unwrap();
        assert_eq!(
            status.detail.get("audit_dropped").map(String::as_str),
            Some("2")
        );
    }

    /// A queue file that blocks on open stands in for a stalled disk.
    #[cfg(unix)]
    #[tokio::test]
    async fn audit_queue_io_does_not_block_the_async_runtime() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        ipc(&module, register("s-audit", "claude")).await;
        let fifo = dir.path().join("audit_queue.jsonl");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let reader = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::fs::read(fifo).unwrap()
        });

        let handler = Arc::new(RuntimeIpcHandler {
            rt: Arc::clone(module.rt().unwrap()),
        });
        let started = std::time::Instant::now();
        let record =
            tokio::spawn(
                async move { handler.handle(test_owner_uid(), audit("s-audit", 1)).await },
            );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "a stalled audit write blocked the runtime for {:?}",
            started.elapsed()
        );
        assert!(matches!(record.await.unwrap(), IpcResponse::Ok { .. }));
        assert!(!reader.join().unwrap().is_empty());
    }

    fn one_event(edit: impl FnOnce(&mut AuditEvent)) -> IpcRequest {
        let IpcRequest::RecordAudit { mut events } = audit("s-audit", 1) else {
            unreachable!()
        };
        edit(&mut events[0]);
        IpcRequest::RecordAudit { events }
    }

    async fn detail(module: &AiSandboxModule, key: &str) -> Option<String> {
        module.status().await.unwrap().detail.get(key).cloned()
    }

    /// Accepted, refused and refused positions of a successful audit reply.
    fn receipt(response: IpcResponse) -> (usize, usize, Vec<usize>) {
        match response {
            IpcResponse::Ok { audit: Some(a) } => (a.accepted, a.refused, a.refused_positions),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    /// A batch for `ids`, in that order.
    fn batch(ids: &[&str]) -> IpcRequest {
        let events = ids
            .iter()
            .flat_map(|id| {
                let IpcRequest::RecordAudit { events } = audit(id, 1) else {
                    unreachable!()
                };
                events
            })
            .collect();
        IpcRequest::RecordAudit { events }
    }

    /// An error would make a client send the stored events again.
    #[tokio::test]
    async fn a_mixed_audit_batch_succeeds_and_says_what_was_refused() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        ipc(&module, register("s-audit", "claude")).await;
        let mixed = batch(&["other", "s-audit", "other", "s-audit"]);
        let reply = ipc(&module, mixed).await;
        assert_eq!(receipt(reply), (2, 2, vec![0, 2]));
        assert_eq!(detail(&module, "audit_queue_depth").await.unwrap(), "2");
        let all = ipc(&module, batch(&["s-audit"])).await;
        assert_eq!(receipt(all), (1, 0, vec![]));
        assert_eq!(receipt(ipc(&module, batch(&[])).await), (0, 0, vec![]));
        let none = ipc(&module, batch(&["other", "other"])).await;
        assert!(matches!(none, IpcResponse::Error { .. }), "{none:?}");
    }

    /// An event too large for the queue is not stored, so not accepted.
    #[tokio::test]
    async fn an_event_the_queue_cannot_hold_is_reported_refused() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_max_bytes: 600\n").await;
        ipc(&module, register("s-audit", "claude")).await;
        let IpcRequest::RecordAudit { mut events } = batch(&["s-audit", "s-audit"]) else {
            unreachable!()
        };
        events[0].binary_path = Some("b".repeat(1000));
        let reply = ipc(&module, IpcRequest::RecordAudit { events }).await;
        assert_eq!(receipt(reply), (1, 1, vec![0]));
        assert_eq!(detail(&module, "audit_dropped").await.unwrap(), "1");
    }

    /// Clients built for the bare `ok` still read the reply.
    #[test]
    fn the_audit_receipt_keeps_the_wire_format_of_ok() {
        #[derive(serde::Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum Before {
            Ok,
        }
        let plain = serde_json::to_string(&IpcResponse::OK).unwrap();
        assert_eq!(plain, r#"{"status":"ok"}"#);
        let with_receipt = serde_json::to_string(&IpcResponse::Ok {
            audit: Some(crate::ipc::AuditReceipt::default()),
        })
        .unwrap();
        assert!(matches!(
            serde_json::from_str(&with_receipt),
            Ok(Before::Ok)
        ));
        assert!(matches!(
            serde_json::from_str(&plain),
            Ok(IpcResponse::Ok { audit: None })
        ));
    }

    #[tokio::test]
    async fn record_audit_refuses_invalid_events_and_counts_them() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        ipc(&module, register("s-audit", "claude")).await;
        let bad: [fn(&mut AuditEvent); 9] = [
            |e| e.event_id = "not-a-uuid".to_string(),
            |e| e.event_id = "00000000-0000-4000-8000-00000000000A".to_string(),
            |e| e.occurred_at = "yesterday".to_string(),
            |e| e.occurred_at = "2126-12-26T10:00:00Z".to_string(),
            |e| e.occurred_at = "2026-12-26T10:00\u{e9}+00:00".to_string(),
            |e| e.port = 0,
            |e| e.host = Some("h".repeat(256)),
            |e| e.reason = Some("a\nb".to_string()),
            |e| e.binary_path = Some("b".repeat(4097)),
        ];
        let total = bad.len();
        for (n, edit) in bad.into_iter().enumerate() {
            let resp = ipc(&module, one_event(edit)).await;
            assert!(
                matches!(resp, IpcResponse::Error { .. }),
                "case {n}: {resp:?}"
            );
        }
        assert_eq!(detail(&module, "audit_queue_depth").await.unwrap(), "0");
        assert_eq!(
            detail(&module, "audit_dropped").await.unwrap(),
            total.to_string()
        );
    }

    #[tokio::test]
    async fn record_audit_reports_a_failed_write() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        ipc(&module, register("s-audit", "claude")).await;
        std::fs::create_dir(dir.path().join("audit_queue.jsonl")).unwrap();
        let resp = ipc(&module, audit("s-audit", 1)).await;
        assert!(matches!(resp, IpcResponse::Error { .. }), "{resp:?}");
        assert_eq!(detail(&module, "audit_dropped").await.unwrap(), "1");
    }

    #[tokio::test]
    async fn audit_queue_is_capped_by_total_bytes() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "audit_queue_max_bytes: 2000\n").await;
        ipc(&module, register("s-audit", "claude")).await;
        ipc(&module, audit("s-audit", 100)).await;
        let size = std::fs::metadata(dir.path().join("audit_queue.jsonl"))
            .unwrap()
            .len();
        assert!(size <= 2000, "{size}");
        assert_ne!(detail(&module, "audit_dropped").await.unwrap(), "0");
        assert_ne!(detail(&module, "audit_queue_depth").await.unwrap(), "0");
    }

    #[tokio::test]
    async fn stop_drains_queued_proxy_events() {
        let dir = TempDir::new().unwrap();
        let config = format!(
            "auto_install_runtime: false\nuser_socket_path: {}\n",
            yaml_path(&dir.path().join("s.sock"))
        );
        let module = module_with(&dir, &Arc::default(), &config).await;
        module.start().await.unwrap();
        let tx = module.rt().unwrap().audit_tx.lock().await.clone().unwrap();
        let IpcRequest::RecordAudit { events } = audit("s-audit", 300) else {
            unreachable!()
        };
        for event in events {
            tx.try_send(event).unwrap();
        }
        module.stop().await.unwrap();
        assert_eq!(detail(&module, "audit_queue_depth").await.unwrap(), "300");
    }

    /// The queue is stuck, as behind a hung disk. `stop` still returns, and
    /// every event, the one already taken included, is counted.
    #[tokio::test]
    async fn a_stuck_audit_queue_loses_nothing_silently_and_does_not_block_stop() {
        let dir = TempDir::new().unwrap();
        let module = started(&dir, "").await;
        let rt = Arc::clone(module.rt().unwrap());
        let stuck = Arc::clone(&rt.audit_queue).lock_owned().await;
        let tx = rt.audit_tx.lock().await.clone().unwrap();
        let IpcRequest::RecordAudit { events } = audit("s-audit", 10) else {
            unreachable!()
        };
        for event in events {
            tx.try_send(event).unwrap();
        }
        // Let the sink take the first one.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        drop(tx);
        tokio::time::timeout(TASK_STOP_DEADLINE - Duration::from_secs(1), module.stop())
            .await
            .expect("stop is blocked by the audit queue")
            .unwrap();
        assert_eq!(rt.audit_dropped.load(Ordering::Relaxed), 10);
        drop(stuck);
    }

    #[tokio::test]
    async fn corrupt_audit_meta_is_shown_degraded_and_does_not_refuse_sandboxes() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("audit_meta.json"), b"{oops").unwrap();
        let config = format!(
            "auto_install_runtime: false\nuser_socket_path: {}\n",
            yaml_path(&dir.path().join("s.sock"))
        );
        // Twice: the loss stays visible after the file has been set aside.
        for _ in 0..2 {
            let module = module_with(&dir, &Arc::default(), &config).await;
            module.start().await.unwrap();
            let health = module.health().await;
            assert_eq!(health.level, HealthLevel::Degraded);
            assert!(health.message.contains("audit"), "{}", health.message);
            assert_eq!(
                detail(&module, "audit_loss_unknown").await.as_deref(),
                Some("true")
            );
            assert!(policy_snapshot(&module).await.allow_new_sandboxes);
            module.stop().await.unwrap();
        }
        assert!(dir.path().join("audit_meta.json.corrupt").exists());
    }

    struct DynamicConfigHost {
        inner: Arc<TestHost>,
        config: StdMutex<Vec<u8>>,
    }

    impl HostServices for DynamicConfigHost {
        fn logger(&self) -> Arc<dyn Logger> {
            self.inner.logger()
        }
        fn secrets(&self) -> Arc<dyn SecretStore> {
            self.inner.secrets()
        }
        fn license(&self) -> Arc<dyn penguin_sdk::LicenseChecker> {
            self.inner.license()
        }
        fn metrics(&self) -> Arc<dyn Metrics> {
            self.inner.metrics()
        }
        fn config(&self) -> Vec<u8> {
            self.config.lock().unwrap().clone()
        }
        fn data_dir(&self) -> PathBuf {
            self.inner.data_dir()
        }
        fn events(&self) -> Arc<dyn EventSink> {
            self.inner.events()
        }
    }

    #[tokio::test]
    async fn live_config_hot_reload_updates_policy_and_fails_safe_on_bad_config() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let host = Arc::new(DynamicConfigHost {
            inner: host_with(&dir, &secrets, ""),
            config: StdMutex::new(
                "policy:\n  version: 1\n  network:\n    endpoints:\n      - host: first.example\n        port: 443\n  harnesses: [claude, hermes]\n"
                    .as_bytes()
                    .to_vec(),
            ),
        });
        let module = test_module(&dir);
        module
            .init(Arc::clone(&host) as Arc<dyn HostServices>)
            .await
            .unwrap();
        // Verify runtime check populates snapshot runtime_path.
        assert!(module.rt().unwrap().runtime.check().await.installed);

        let IpcResponse::Policy { snapshot } = ipc(&module, IpcRequest::GetPolicy).await else {
            panic!("expected policy");
        };
        assert!(snapshot.managed);
        assert!(snapshot.allow_new_sandboxes);
        assert_eq!(snapshot.daemon_version, MODULE_VERSION);
        assert_eq!(snapshot.daemon_pid, std::process::id());
        assert_eq!(
            snapshot.runtime_path.as_deref(),
            Some(
                dir.path()
                    .join("bin/current/runsc")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(snapshot.policy.network.endpoints[0].host, "first.example");

        // 1. Valid hot-reload updates policy and etag.
        let etag = "cd".repeat(32);
        let second_cfg = format!(
            "policy_etag: {etag}\npolicy:\n  version: 1\n  network:\n    endpoints:\n      - host: second.example\n        port: 443\n  harnesses: [claude]\n"
        );
        *host.config.lock().unwrap() = second_cfg.as_bytes().to_vec();
        let IpcResponse::Policy { snapshot: snap2 } = ipc(&module, IpcRequest::ReloadPolicy).await
        else {
            panic!("expected policy");
        };
        assert!(snap2.allow_new_sandboxes);
        assert_eq!(snap2.etag.as_deref(), Some(etag.as_str()));
        assert_eq!(snap2.policy.network.endpoints[0].host, "second.example");

        // 2. Invalid reload keeps last-good policy for running sandboxes and refuses new ones.
        *host.config.lock().unwrap() = b"policy:\n  version: 99\n".to_vec();
        let IpcResponse::Policy { snapshot: snap_bad } =
            ipc(&module, IpcRequest::ReloadPolicy).await
        else {
            panic!("expected policy");
        };
        assert!(!snap_bad.allow_new_sandboxes);
        assert!(
            snap_bad
                .deny_reason
                .unwrap()
                .contains("reloaded config invalid")
        );
        assert_eq!(snap_bad.policy.network.endpoints[0].host, "second.example");
        assert!(matches!(
            ipc(&module, register("s-refused", "claude")).await,
            IpcResponse::Error { .. }
        ));

        // 3. Reverting to valid config clears config_error.
        *host.config.lock().unwrap() = second_cfg.as_bytes().to_vec();
        let IpcResponse::Policy {
            snapshot: snap_recovered,
        } = ipc(&module, IpcRequest::ReloadPolicy).await
        else {
            panic!("expected policy");
        };
        assert!(snap_recovered.allow_new_sandboxes);
        assert!(snap_recovered.deny_reason.is_none());

        // 4. Clearing policy never un-manages the machine.
        host.config.lock().unwrap().clear();
        let IpcResponse::Policy {
            snapshot: snap_empty,
        } = ipc(&module, IpcRequest::ReloadPolicy).await
        else {
            panic!("expected policy");
        };
        assert!(snap_empty.managed);
        assert!(!snap_empty.allow_new_sandboxes);
    }

    #[tokio::test]
    async fn ipc_ping_list_stop_clean_and_audit_enforce_uid_isolation() {
        let dir = TempDir::new().unwrap();
        let module = module_with(&dir, &Arc::default(), "").await;
        allow_any_pid_owner(&module);
        let owner = test_owner_uid();
        let other = owner + 1;

        let IpcResponse::Pong {
            version,
            pid,
            active_sandboxes,
            managed,
            runtime_installed,
            policy_etag,
        } = ipc_as(&module, owner, IpcRequest::Ping).await
        else {
            panic!("expected pong");
        };
        assert_eq!(version, MODULE_VERSION);
        assert_eq!(pid, std::process::id());
        assert_eq!(active_sandboxes, 0);
        assert!(!managed);
        assert!(!runtime_installed);
        assert!(policy_etag.is_none());

        let (owner_addr, _) = proxy_of(
            ipc_as(
                &module,
                owner,
                IpcRequest::RegisterSandbox {
                    sandbox_id: "sbx-owner-1".to_string(),
                    agent: "hermes".to_string(),
                    started_at: "2026-12-26T10:00:00Z".to_string(),
                    pid: Some(std::process::id()),
                    name: Some("my-session".to_string()),
                    workdir: Some("/work".to_string()),
                    orca: Some(crate::policy::OrcaMetadata {
                        pane_key: Some("p-1".to_string()),
                        workspace_id: None,
                        worktree_id: None,
                        tab_id: None,
                    }),
                    gshell_version: Some("1.2.3".to_string()),
                    guest_fingerprint: Some("fp-abc".to_string()),
                    features: vec!["persist".to_string()],
                },
            )
            .await,
        );
        proxy_of(ipc_as(&module, other, register("sbx-other-1", "claude")).await);

        // Record one audit event for each owner.
        assert!(matches!(
            ipc_as(&module, owner, audit("sbx-owner-1", 1)).await,
            IpcResponse::Ok { .. }
        ));
        assert!(matches!(
            ipc_as(&module, other, audit("sbx-other-1", 1)).await,
            IpcResponse::Ok { .. }
        ));

        // ListSandboxes returns strictly peer's own.
        let IpcResponse::SandboxList { sandboxes } =
            ipc_as(&module, owner, IpcRequest::ListSandboxes).await
        else {
            panic!("expected sandbox list");
        };
        assert_eq!(sandboxes.len(), 1);
        assert_eq!(sandboxes[0].sandbox_id, "sbx-owner-1");
        assert_eq!(sandboxes[0].name.as_deref(), Some("my-session"));
        assert_eq!(
            sandboxes[0].orca.as_ref().unwrap().pane_key.as_deref(),
            Some("p-1")
        );

        // GetAuditEvents returns strictly peer's own.
        let IpcResponse::AuditList { events } = ipc_as(
            &module,
            owner,
            IpcRequest::GetAuditEvents {
                sandbox_id: None,
                limit: 10,
            },
        )
        .await
        else {
            panic!("expected audit list");
        };
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].sandbox_id, "sbx-owner-1");

        // StopSandbox enforces UID ownership and closes the proxy.
        assert!(matches!(
            ipc_as(
                &module,
                other,
                IpcRequest::StopSandbox {
                    sandbox_id: "sbx-owner-1".to_string(),
                },
            )
            .await,
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            ipc_as(
                &module,
                owner,
                IpcRequest::StopSandbox {
                    sandbox_id: "sbx-owner-1".to_string(),
                },
            )
            .await,
            IpcResponse::Ok { audit: None }
        ));
        assert!(refuses_connections(&owner_addr).await);

        // CleanSandboxes never removes running/stopping records or other UID's records.
        let IpcResponse::CleanReport {
            examined,
            cleaned,
            skipped,
        } = ipc_as(
            &module,
            owner,
            IpcRequest::CleanSandboxes {
                all: true,
                max_age_secs: 0,
            },
        )
        .await
        else {
            panic!("expected clean report");
        };
        assert_eq!((examined, cleaned, skipped), (1, 0, 1));

        // Once owner confirms stopped, CleanSandboxes removes only owner's record.
        assert!(matches!(
            ipc_as(
                &module,
                owner,
                IpcRequest::UpdateSandboxState {
                    sandbox_id: "sbx-owner-1".to_string(),
                    state: "stopped".to_string(),
                },
            )
            .await,
            IpcResponse::Ok { audit: None }
        ));
        let IpcResponse::CleanReport {
            examined,
            cleaned,
            skipped,
        } = ipc_as(
            &module,
            owner,
            IpcRequest::CleanSandboxes {
                all: true,
                max_age_secs: 0,
            },
        )
        .await
        else {
            panic!("expected clean report");
        };
        assert_eq!((examined, cleaned, skipped), (1, 1, 0));
        // Other UID's sandbox is completely untouched.
        let IpcResponse::SandboxList { sandboxes: others } =
            ipc_as(&module, other, IpcRequest::ListSandboxes).await
        else {
            panic!("expected sandbox list");
        };
        assert_eq!(others.len(), 1);
        assert_eq!(others[0].sandbox_id, "sbx-other-1");
    }
}
