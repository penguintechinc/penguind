//! [`penguin_sdk::Module`] implementation for `penguin-ai-sandbox`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use penguin_sdk::{
    CommandResult, CommandSpec, FlagSpec, FlagType, HealthLevel, HealthReport, HostServices,
    Module, ModuleError, ModuleInfo, ModuleState, SecretError, Status, SystemBroker,
};

use crate::broker::CoreSystemBroker;
use crate::client::{
    ApiFailure, AuditEvent, StatusReportRequest, SyncOutcome, WaddleAiSandboxClient,
};
use crate::config::{CONFIG_SCHEMA, ModuleConfig, SandboxMode};
use crate::error::AiSandboxError;
use crate::flags::ResolvedFlags;
use crate::installer::{
    file_sha256, inspect_runtime, install_agent_wrappers, install_gvisor_runtime,
    runtime_target_for, uninstall_runtime,
};
use crate::ipc::{IpcHandler, IpcRequest, IpcResponse, PolicySnapshot};
use crate::metrics::AiSandboxMetrics;
use crate::plugins::{PluginManifest, PluginRegistry, build_mcp_isolation_plan};
use crate::policy::{
    EffectivePolicy, apply_managed_overlay, check_overlay_for_managed, compile_unmanaged_policy,
    parse_iso8601_utc_secs, resolve_fs_access,
};
use crate::store::{
    AuditQueue, CachedPolicyState, MAX_AUDIT_BATCH_BYTES, MAX_AUDIT_BATCH_EVENTS, SandboxInventory,
    SandboxRecord,
};
use crate::user_proxy::{SandboxEgressProxy, start_egress_proxy};

const MODULE_NAME: &str = "penguin-ai-sandbox";
const MODULE_VERSION: &str = "0.1.0";
const CREDENTIAL_SECRET_KEY: &str = "machine_credential";
const PENDING_CREDENTIAL_SECRET_KEY: &str = "pending_credential";
const ROTATE_LEAD_SECS: i64 = 14 * 86_400;

/// Constructs an uninitialized [`AiSandboxModule`] for `penguin-sdk` registries.
pub fn factory() -> Box<dyn Module> {
    Box::new(AiSandboxModule::new())
}

struct ModuleRuntime {
    config: ModuleConfig,
    data_dir: PathBuf,
    state: Mutex<CachedPolicyState>,
    audit_queue: Mutex<AuditQueue>,
    inventory: Mutex<SandboxInventory>,
    plugins: Mutex<PluginRegistry>,
    proxies: Mutex<HashMap<String, SandboxEgressProxy>>,
    shared_policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: Mutex<Option<mpsc::UnboundedSender<AuditEvent>>>,
    metrics: AiSandboxMetrics,
    host: Arc<dyn HostServices>,
}

/// The `penguin-ai-sandbox` system module.
pub struct AiSandboxModule {
    runtime: OnceLock<Arc<ModuleRuntime>>,
    running: AtomicBool,
    cancel: Mutex<Option<CancellationToken>>,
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
        }
    }

    fn rt(&self) -> Result<&Arc<ModuleRuntime>, ModuleError> {
        self.runtime
            .get()
            .ok_or_else(|| ModuleError::new("module not initialized"))
    }

    /// Runs one sync + status + audit cycle against WaddleAI.
    pub async fn sync_once(&self) -> Result<(), AiSandboxError> {
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| AiSandboxError::Config("module not initialized".to_string()))?;
        run_sync_cycle(rt).await
    }

    /// Enrolls this machine with WaddleAI using `enrollment_token` (`wase_...`).
    pub async fn enroll(
        &self,
        server_url: &str,
        enrollment_token: &str,
        machine_name: &str,
    ) -> Result<String, AiSandboxError> {
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| AiSandboxError::Config("module not initialized".to_string()))?;
        let client = WaddleAiSandboxClient::new(server_url)?;
        let tok = Zeroizing::new(enrollment_token.trim().to_string());
        let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);

        let resp = client
            .enroll(&tok, machine_name, &platform, MODULE_VERSION)
            .await
            .map_err(|f| AiSandboxError::Client(f.to_string()))?;

        rt.host
            .secrets()
            .set(CREDENTIAL_SECRET_KEY, resp.credential.as_bytes())
            .await
            .map_err(|e| AiSandboxError::Client(format!("failed to store credential: {e}")))?;
        let _ = rt
            .host
            .secrets()
            .delete(PENDING_CREDENTIAL_SECRET_KEY)
            .await;

        {
            let mut st = rt.state.lock().await;
            st.enrolled = true;
            st.revoked = false;
            st.machine_id = Some(resp.machine_id.clone());
            st.server_url = Some(server_url.trim().trim_end_matches('/').to_string());
            st.etag = None;
            st.http_etag = None;
            st.last_error = None;
            st.credential_expires_at_epoch_s = parse_iso8601_utc_secs(&resp.expires_at);
            st.save(&rt.data_dir)?;
        }

        // Best-effort immediate policy pull after enrollment.
        let _ = run_sync_cycle(rt).await;
        Ok(resp.machine_id)
    }

    /// Unenrolls this machine locally, deleting stored credentials and state.
    pub async fn unenroll(&self) -> Result<(), AiSandboxError> {
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| AiSandboxError::Config("module not initialized".to_string()))?;
        match rt.host.secrets().delete(CREDENTIAL_SECRET_KEY).await {
            Ok(()) | Err(SecretError::NotFound) => {}
            Err(e) => {
                return Err(AiSandboxError::Client(format!(
                    "failed to delete credential: {e}"
                )));
            }
        }
        let _ = rt
            .host
            .secrets()
            .delete(PENDING_CREDENTIAL_SECRET_KEY)
            .await;

        {
            let mut st = rt.state.lock().await;
            *st = CachedPolicyState::default();
            st.save(&rt.data_dir)?;
        }
        {
            let mut inv = rt.inventory.lock().await;
            let running: Vec<String> = inv
                .list()
                .into_iter()
                .filter(|r| r.state == "running")
                .map(|r| r.sandbox_id)
                .collect();
            for id in running {
                inv.mark_stopped(&id);
            }
            inv.save(&rt.data_dir)?;
        }
        rt.metrics.running_sandboxes.set(0);
        Ok(())
    }
}

#[async_trait]
impl Module for AiSandboxModule {
    fn info(&self) -> ModuleInfo {
        ModuleInfo {
            name: MODULE_NAME.to_string(),
            version: MODULE_VERSION.to_string(),
            description: "Local gVisor sandbox policy sync, audit queue, and egress proxy"
                .to_string(),
            license_feature: String::new(),
        }
    }

    async fn init(&self, host: Arc<dyn HostServices>) -> Result<(), ModuleError> {
        let config = ModuleConfig::from_bytes(&host.config())
            .map_err(|e| ModuleError::new(format!("invalid config: {e}")))?;
        let data_dir = host.data_dir();
        std::fs::create_dir_all(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;

        let state =
            CachedPolicyState::load(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;
        let audit_queue = AuditQueue::load(&data_dir, config.audit_queue_capacity)
            .map_err(|e| ModuleError::new(e.to_string()))?;
        let inventory =
            SandboxInventory::load(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;
        let plugins =
            PluginRegistry::load(&data_dir).map_err(|e| ModuleError::new(e.to_string()))?;
        let metrics = AiSandboxMetrics::register(host.metrics().as_ref());

        metrics
            .running_sandboxes
            .set(inventory.running_count() as i64);
        metrics.audit_queue_depth.set(audit_queue.len() as i64);

        let rt = Arc::new(ModuleRuntime {
            config,
            data_dir,
            state: Mutex::new(state),
            audit_queue: Mutex::new(audit_queue),
            inventory: Mutex::new(inventory),
            plugins: Mutex::new(plugins),
            proxies: Mutex::new(HashMap::new()),
            shared_policy: Arc::new(RwLock::new(EffectivePolicy::default())),
            audit_tx: Mutex::new(None),
            metrics,
            host,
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
            }
            *guard = Some(cancel.clone());
        }
        self.running.store(true, Ordering::SeqCst);
        rt.metrics.up.set(1);

        // Start audit-event sink that persists proxy audit events into AuditQueue.
        let (tx, mut rx) = mpsc::unbounded_channel::<AuditEvent>();
        *rt.audit_tx.lock().await = Some(tx);
        let audit_rt = Arc::clone(&rt);
        let audit_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = audit_cancel.cancelled() => break,
                    maybe_ev = rx.recv() => {
                        let Some(ev) = maybe_ev else { break };
                        let decision = if ev.allowed { "allowed" } else { "denied" };
                        audit_rt
                            .metrics
                            .egress_decisions_total
                            .with_label_values(&[decision])
                            .inc();
                        let mut q = audit_rt.audit_queue.lock().await;
                        if let Ok(true) = q.push(ev) {
                            audit_rt.metrics.audit_dropped_total.inc();
                        }
                        audit_rt.metrics.audit_queue_depth.set(q.len() as i64);
                    }
                }
            }
        });

        if rt.config.auto_install_runtime && current_flags(&rt).auto_install {
            let install_rt = Arc::clone(&rt);
            tokio::spawn(async move {
                let bin_dir = runtime_bin_dir(&install_rt);
                if let Ok(target) = runtime_target_for(std::env::consts::OS, std::env::consts::ARCH)
                {
                    let asset_dir = install_rt
                        .config
                        .runtime_asset_dir
                        .as_deref()
                        .map(PathBuf::from);
                    if let Err(err) =
                        install_gvisor_runtime(&bin_dir, &target, asset_dir.as_deref(), false).await
                    {
                        tracing::warn!(error = %err, "auto-install of gVisor runtime failed");
                    } else {
                        let _ = install_agent_wrappers(&bin_dir);
                    }
                }
            });
        }

        // Start local UDS IPC server if on Unix, enforcing kernel peer UID.
        #[cfg(unix)]
        {
            let sock_path = rt
                .config
                .user_socket_path
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| rt.data_dir.join("ai-sandbox.sock"));
            let ipc_rt = Arc::clone(&rt);
            let ipc_cancel = cancel.clone();
            let uid = current_uid();
            tokio::spawn(async move {
                let handler = Arc::new(RuntimeIpcHandler { rt: ipc_rt });
                if let Err(err) = crate::ipc::serve_ipc(&sock_path, uid, handler, ipc_cancel).await
                {
                    tracing::warn!(error = %err, "ai-sandbox IPC server exited");
                }
            });
        }

        // Start background WaddleAI sync/status/audit loop.
        let sync_rt = Arc::clone(&rt);
        let sync_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let enrolled = { sync_rt.state.lock().await.enrolled };
                if enrolled
                    && sync_rt.config.mode != SandboxMode::Unmanaged
                    && let Err(err) = run_sync_cycle(&sync_rt).await
                {
                    tracing::debug!(error = %err, "ai-sandbox sync cycle failed");
                }
                let poll_s = {
                    let st = sync_rt.state.lock().await;
                    st.poll_interval_s.max(5)
                };
                tokio::select! {
                    _ = sync_cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(poll_s)) => {}
                }
            }
        });

        Ok(())
    }

    async fn stop(&self) -> Result<(), ModuleError> {
        let mut guard = self.cancel.lock().await;
        if let Some(cancel) = guard.take() {
            cancel.cancel();
        }
        self.running.store(false, Ordering::SeqCst);
        if let Some(rt) = self.runtime.get() {
            rt.metrics.up.set(0);
            *rt.audit_tx.lock().await = None;
            let mut proxies = rt.proxies.lock().await;
            for (_, proxy) in proxies.drain() {
                proxy.stop();
            }
        }
        Ok(())
    }

    async fn status(&self) -> Result<Status, ModuleError> {
        let rt = self.rt()?;
        let st = rt.state.lock().await;
        let inv = rt.inventory.lock().await;
        let q = rt.audit_queue.lock().await;
        let now = now_epoch_s();

        let mut detail = HashMap::new();
        let rt_status = inspect_runtime(&runtime_bin_dir(rt));
        let flags = current_flags(rt);
        detail.insert("enrolled".to_string(), st.enrolled.to_string());
        detail.insert("revoked".to_string(), st.revoked.to_string());
        detail.insert("stale".to_string(), st.is_stale_at(now).to_string());
        detail.insert(
            "plugins_enabled".to_string(),
            (rt.config.plugins_enabled && flags.plugins).to_string(),
        );
        detail.insert(
            "mcp_isolation_mode".to_string(),
            format!("{:?}", rt.config.mcp_isolation_mode).to_lowercase(),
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
        detail.insert("audit_queue_depth".to_string(), q.len().to_string());
        if let Some(id) = &st.machine_id {
            detail.insert("machine_id".to_string(), id.clone());
        }
        if let Some(etag) = &st.etag {
            detail.insert("applied_etag".to_string(), etag.clone());
        }

        let state = if !self.running.load(Ordering::SeqCst) {
            ModuleState::Stopped
        } else if st.revoked || st.is_stale_at(now) {
            ModuleState::Degraded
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
        let (revoked, stale, enrolled) = {
            let st = rt.state.lock().await;
            (st.revoked, st.is_stale_at(now_epoch_s()), st.enrolled)
        };
        if revoked {
            return HealthReport {
                level: HealthLevel::Unhealthy,
                message: "machine revoked".to_string(),
                checked_at: SystemTime::now(),
            };
        }
        if stale {
            return HealthReport {
                level: HealthLevel::Degraded,
                message: "cached policy stale beyond max_stale_s".to_string(),
                checked_at: SystemTime::now(),
            };
        }
        let rt_status = inspect_runtime(&runtime_bin_dir(rt));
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
            message: if enrolled {
                "managed".to_string()
            } else if rt.config.policy.is_some() {
                "hub-managed".to_string()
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
                short: "Show enrollment, policy, and sandbox status".to_string(),
                ..Default::default()
            },
            CommandSpec {
                name: "enroll".to_string(),
                use_line: "enroll --url <url> --token <wase_...> [--name <host>]".to_string(),
                short: "Enroll this machine with WaddleAI".to_string(),
                flags: vec![
                    FlagSpec {
                        name: "url".to_string(),
                        shorthand: "u".to_string(),
                        usage: "WaddleAI management base URL".to_string(),
                        flag_type: FlagType::String,
                        ..Default::default()
                    },
                    FlagSpec {
                        name: "token".to_string(),
                        shorthand: "t".to_string(),
                        usage: "One-time enrollment token (prefer --token-file or WADDLEAI_ENROLL_TOKEN)".to_string(),
                        flag_type: FlagType::String,
                        ..Default::default()
                    },
                    FlagSpec {
                        name: "token-file".to_string(),
                        usage: "Path to file containing the one-time enrollment token".to_string(),
                        flag_type: FlagType::String,
                        ..Default::default()
                    },
                    FlagSpec {
                        name: "name".to_string(),
                        shorthand: "n".to_string(),
                        usage: "Machine display name".to_string(),
                        flag_type: FlagType::String,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            CommandSpec {
                name: "unenroll".to_string(),
                use_line: "unenroll [--force]".to_string(),
                short: "Remove WaddleAI machine credential and revert to unmanaged mode"
                    .to_string(),
                flags: vec![FlagSpec {
                    name: "force".to_string(),
                    shorthand: "f".to_string(),
                    usage: "Required to unenroll when mode=managed".to_string(),
                    flag_type: FlagType::Bool,
                    ..Default::default()
                }],
                ..Default::default()
            },
            CommandSpec {
                name: "sync".to_string(),
                use_line: "sync".to_string(),
                short: "Sync policy, status, and audit queue with WaddleAI immediately"
                    .to_string(),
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
                short: "Remove installed gVisor binaries, wrappers, and machine credential"
                    .to_string(),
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
            "enroll" => {
                let url = flags
                    .get("url")
                    .cloned()
                    .or_else(|| rt.config.server_url.clone())
                    .ok_or_else(|| ModuleError::new("--url is required"))?;
                let token = if let Some(tf) = flags.get("token-file") {
                    std::fs::read_to_string(tf).map_err(|e| {
                        ModuleError::new(format!("failed to read --token-file: {e}"))
                    })?
                } else if let Ok(env_tok) = std::env::var("WADDLEAI_ENROLL_TOKEN") {
                    env_tok
                } else {
                    flags.get("token").cloned().ok_or_else(|| {
                        ModuleError::new(
                            "--token-file, WADDLEAI_ENROLL_TOKEN, or --token is required",
                        )
                    })?
                };
                let name = flags
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| "workstation".to_string());
                match self.enroll(&url, &token, &name).await {
                    Ok(machine_id) => Ok(CommandResult {
                        output: format!("enrolled machine_id={machine_id}\n"),
                        json: serde_json::to_vec(&serde_json::json!({ "machine_id": machine_id }))
                            .unwrap_or_default(),
                        exit_code: 0,
                    }),
                    Err(e) => Ok(CommandResult {
                        output: format!("enroll failed: {e}\n"),
                        json: Vec::new(),
                        exit_code: 1,
                    }),
                }
            }
            "unenroll" => {
                let force = flags.get("force").is_some_and(|v| v == "true" || v == "1");
                if rt.config.mode == SandboxMode::Managed && !force {
                    return Err(ModuleError::new(
                        "unenroll in managed mode requires --force",
                    ));
                }
                match self.unenroll().await {
                    Ok(()) => Ok(CommandResult {
                        output: "unenrolled\n".to_string(),
                        json: Vec::new(),
                        exit_code: 0,
                    }),
                    Err(e) => Ok(CommandResult {
                        output: format!("unenroll failed: {e}\n"),
                        json: Vec::new(),
                        exit_code: 1,
                    }),
                }
            }
            "sync" => match self.sync_once().await {
                Ok(()) => Ok(CommandResult {
                    output: "sync ok\n".to_string(),
                    json: Vec::new(),
                    exit_code: 0,
                }),
                Err(e) => Ok(CommandResult {
                    output: format!("sync failed: {e}\n"),
                    json: Vec::new(),
                    exit_code: 1,
                }),
            },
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
                        for path_str in &rt.config.local_overlays {
                            match std::fs::read_to_string(path_str) {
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
                let mut inv = rt.inventory.lock().await;
                let ok = inv.request_stop(id);
                let _ = inv.save(&rt.data_dir);
                Ok(CommandResult {
                    output: if ok {
                        format!("stop requested for {id}\n")
                    } else {
                        format!("sandbox {id} is not running\n")
                    },
                    json: Vec::new(),
                    exit_code: i32::from(!ok),
                })
            }
            "setup" => {
                let force = flags.get("force").is_some_and(|v| v == "true" || v == "1");
                let bin_dir = runtime_bin_dir(rt);
                let target = runtime_target_for(std::env::consts::OS, std::env::consts::ARCH)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                let asset_dir = rt.config.runtime_asset_dir.as_deref().map(PathBuf::from);
                let status = install_gvisor_runtime(&bin_dir, &target, asset_dir.as_deref(), force)
                    .await
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                install_agent_wrappers(&bin_dir).map_err(|e| ModuleError::new(e.to_string()))?;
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
                let _ = self.stop().await;
                let _ = self.unenroll().await;
                uninstall_runtime(&runtime_bin_dir(rt))
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(CommandResult {
                    output: "uninstalled gVisor runtime, wrappers, and machine credential\n"
                        .to_string(),
                    json: Vec::new(),
                    exit_code: 0,
                })
            }
            "plugin" => {
                let sub = path.get(1).map(String::as_str).unwrap_or("list");
                let flags = current_flags(rt);
                let plugins_allowed = rt.config.plugins_enabled && flags.plugins;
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
                        if let Some(allowlist) = &rt.config.allowed_plugins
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
                            && let Some(allowlist) = &rt.config.allowed_plugins
                            && !allowlist.iter().any(|a| a == name)
                        {
                            return Err(ModuleError::new(format!(
                                "plugin '{name}' is not in hub-api allowed_plugins"
                            )));
                        }
                        let mut reg = rt.plugins.lock().await;
                        let ok = reg.set_enabled(name, enable);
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
                match sub {
                    "list" => {
                        let reg = rt.plugins.lock().await;
                        let base = if rt.config.plugins_enabled && flags.plugins {
                            reg.build_harness_registry()
                        } else {
                            crate::plugins::HarnessRegistry::with_builtins()
                        };
                        let harnesses: Vec<_> = base
                            .list()
                            .into_iter()
                            .filter(|h| !rt.config.disabled_harnesses.contains(&h.name))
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
                let payload = serde_json::json!({
                    "flags": flags,
                    "kill_switches": flags.as_map(),
                    "hub_config": {
                        "plugins_enabled": rt.config.plugins_enabled,
                        "allowed_plugins": rt.config.allowed_plugins,
                        "disabled_harnesses": rt.config.disabled_harnesses,
                        "mcp_isolation_mode": rt.config.mcp_isolation_mode,
                        "auto_install_runtime": rt.config.auto_install_runtime,
                        "hot_reload_interval_s": rt.config.hot_reload_interval_s,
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
                let broker = CoreSystemBroker::with_default_grants(snap.policy);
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

struct RuntimeIpcHandler {
    rt: Arc<ModuleRuntime>,
}

#[async_trait]
impl IpcHandler for RuntimeIpcHandler {
    async fn handle(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::GetPolicy => {
                let snapshot = build_policy_snapshot(&self.rt).await;
                *self.rt.shared_policy.write().await = snapshot.policy.clone();
                IpcResponse::Policy {
                    snapshot: Box::new(snapshot),
                }
            }
            IpcRequest::RegisterSandbox {
                sandbox_id,
                agent,
                started_at,
                pid,
            } => {
                let snap = build_policy_snapshot(&self.rt).await;
                if !snap.allow_new_sandboxes {
                    return IpcResponse::Error {
                        message: snap
                            .deny_reason
                            .unwrap_or_else(|| "new sandboxes refused".to_string()),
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
                        let (t, _rx) = mpsc::unbounded_channel();
                        t
                    }
                };
                let proxy = match start_egress_proxy(
                    sandbox_id.clone(),
                    Arc::clone(&self.rt.shared_policy),
                    audit_tx,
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

                {
                    let mut proxies = self.rt.proxies.lock().await;
                    if let Some(old) = proxies.insert(sandbox_id.clone(), proxy) {
                        old.stop();
                    }
                }
                {
                    let mut inv = self.rt.inventory.lock().await;
                    inv.upsert(SandboxRecord {
                        sandbox_id,
                        agent,
                        state: "running".to_string(),
                        started_at,
                        pid,
                        pending_stop: false,
                    });
                    let _ = inv.save(&self.rt.data_dir);
                    self.rt
                        .metrics
                        .running_sandboxes
                        .set(inv.running_count() as i64);
                }
                IpcResponse::Registered {
                    egress_proxy_addr: proxy_addr,
                }
            }
            IpcRequest::UpdateSandboxState { sandbox_id, state } => {
                if state == "stopped" {
                    {
                        let mut proxies = self.rt.proxies.lock().await;
                        if let Some(p) = proxies.remove(&sandbox_id) {
                            p.stop();
                        }
                    }
                    {
                        let mut inv = self.rt.inventory.lock().await;
                        inv.mark_stopped(&sandbox_id);
                        let _ = inv.save(&self.rt.data_dir);
                        self.rt
                            .metrics
                            .running_sandboxes
                            .set(inv.running_count() as i64);
                    }
                    {
                        let mut st = self.rt.state.lock().await;
                        st.pending_stops.remove(&sandbox_id);
                        let _ = st.save(&self.rt.data_dir);
                    }
                }
                IpcResponse::Ok
            }
            IpcRequest::RecordAudit { events } => {
                let mut q = self.rt.audit_queue.lock().await;
                for ev in events {
                    let decision = if ev.allowed { "allowed" } else { "denied" };
                    self.rt
                        .metrics
                        .egress_decisions_total
                        .with_label_values(&[decision])
                        .inc();
                    if let Ok(true) = q.push(ev) {
                        self.rt.metrics.audit_dropped_total.inc();
                    }
                }
                self.rt.metrics.audit_queue_depth.set(q.len() as i64);
                IpcResponse::Ok
            }
            IpcRequest::BrokerCall { request } => {
                let snap = build_policy_snapshot(&self.rt).await;
                let broker = CoreSystemBroker::with_default_grants(snap.policy);
                // Never trust a caller-supplied module name over the user UDS.
                match broker.execute(MODULE_NAME, request).await {
                    Ok(response) => IpcResponse::Broker { response },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::CheckFsAccess { path, home_dir } => {
                let snap = build_policy_snapshot(&self.rt).await;
                let decision = resolve_fs_access(&snap.policy, &path, home_dir.as_deref());
                IpcResponse::FsDecision {
                    access: IpcResponse::fs_access_label(decision).to_string(),
                }
            }
            IpcRequest::PlanMcpIsolation {
                mode,
                extra_ro,
                extra_rw,
                ports,
            } => {
                let flags = current_flags(&self.rt);
                let effective_mode = if !flags.mcp_isolation {
                    crate::plugins::McpIsolationMode::Host
                } else if self.rt.config.mcp_isolation_mode == crate::plugins::McpIsolationMode::Os
                {
                    crate::plugins::McpIsolationMode::Os
                } else {
                    mode
                };
                match build_mcp_isolation_plan(
                    effective_mode,
                    std::env::consts::OS,
                    &extra_ro,
                    &extra_rw,
                    &ports,
                ) {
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

async fn build_policy_snapshot(rt: &ModuleRuntime) -> PolicySnapshot {
    let now = now_epoch_s();
    // Acquire state and inventory sequentially (never nested) to prevent deadlocks.
    let st_snap = {
        let st = rt.state.lock().await;
        st.clone()
    };
    let inv_items = {
        let inv = rt.inventory.lock().await;
        inv.list()
    };

    let mut stop_ids: std::collections::BTreeSet<String> = st_snap.pending_stops.clone();
    for rec in inv_items {
        if rec.pending_stop && rec.state == "running" {
            stop_ids.insert(rec.sandbox_id);
        }
    }

    if !st_snap.enrolled && rt.config.mode != SandboxMode::Managed {
        let flags = current_flags(rt);
        let mut policy = if let Some(hub_policy) = &rt.config.policy {
            let raw = serde_json::to_string(hub_policy).unwrap_or_default();
            compile_unmanaged_policy(&raw).unwrap_or_default()
        } else if let Some(path) = &rt.config.local_policy_path {
            match std::fs::read_to_string(path)
                .map_err(|e| AiSandboxError::Policy(e.to_string()))
                .and_then(|raw| compile_unmanaged_policy(&raw))
            {
                Ok(p) => p,
                Err(err) => {
                    return PolicySnapshot {
                        policy: EffectivePolicy::default(),
                        etag: None,
                        managed: false,
                        allow_new_sandboxes: false,
                        deny_reason: Some(format!("local policy '{path}' invalid: {err}")),
                        stop_sandbox_ids: stop_ids.into_iter().collect(),
                    };
                }
            }
        } else {
            EffectivePolicy::default()
        };
        policy.gvisor.enforce_tls_sni = flags.sni_check;
        policy.gvisor.enforce_binary_identity = flags.binary_check;
        policy.gvisor.guest_landlock = flags.guest_landlock;
        for ov in &rt.config.local_overlays {
            match std::fs::read_to_string(ov)
                .map_err(|e| AiSandboxError::Policy(e.to_string()))
                .and_then(|raw| apply_managed_overlay(&policy, &raw))
            {
                Ok(merged) => policy = merged,
                Err(err) => {
                    return PolicySnapshot {
                        policy: EffectivePolicy::default(),
                        etag: None,
                        managed: rt.config.policy.is_some(),
                        allow_new_sandboxes: false,
                        deny_reason: Some(format!("overlay '{ov}' rejected: {err}")),
                        stop_sandbox_ids: stop_ids.into_iter().collect(),
                    };
                }
            }
        }
        return PolicySnapshot {
            policy,
            etag: None,
            managed: rt.config.policy.is_some(),
            allow_new_sandboxes: true,
            deny_reason: None,
            stop_sandbox_ids: stop_ids.into_iter().collect(),
        };
    }

    // Managed mode before enrollment (unless hub-api pushed an inline policy).
    if !st_snap.enrolled && rt.config.policy.is_none() {
        return PolicySnapshot {
            policy: EffectivePolicy::default(),
            etag: None,
            managed: true,
            allow_new_sandboxes: false,
            deny_reason: Some(
                "managed mode requires enrollment or hub-api policy before starting sandboxes"
                    .to_string(),
            ),
            stop_sandbox_ids: stop_ids.into_iter().collect(),
        };
    }

    let (mut allow_new, mut deny_reason) = match st_snap.can_start_new_sandbox(now) {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e.to_string())),
    };

    let mut policy = st_snap.policy.clone().unwrap_or_default();
    for ov in &rt.config.local_overlays {
        match std::fs::read_to_string(ov)
            .map_err(|e| AiSandboxError::Policy(e.to_string()))
            .and_then(|raw| apply_managed_overlay(&policy, &raw))
        {
            Ok(merged) => policy = merged,
            Err(err) => {
                allow_new = false;
                deny_reason = Some(format!("overlay '{ov}' rejected: {err}"));
                break;
            }
        }
    }

    PolicySnapshot {
        policy,
        etag: st_snap.etag.clone(),
        managed: true,
        allow_new_sandboxes: allow_new,
        deny_reason,
        stop_sandbox_ids: stop_ids.into_iter().collect(),
    }
}

async fn run_sync_cycle(rt: &Arc<ModuleRuntime>) -> Result<(), AiSandboxError> {
    let start = Instant::now();
    let (server_url, if_none_match, cred_expires_at) = {
        let st = rt.state.lock().await;
        if !st.enrolled {
            return Ok(());
        }
        let url = st
            .server_url
            .clone()
            .or_else(|| rt.config.server_url.clone())
            .ok_or_else(|| AiSandboxError::Config("missing server_url".to_string()))?;
        (url, st.http_etag.clone(), st.credential_expires_at_epoch_s)
    };

    let cred_bytes = rt
        .host
        .secrets()
        .get(CREDENTIAL_SECRET_KEY)
        .await
        .map_err(|e| AiSandboxError::Client(format!("missing machine credential: {e}")))?;
    let mut cred = Zeroizing::new(
        String::from_utf8(cred_bytes)
            .map_err(|_| AiSandboxError::Client("invalid utf8 credential".to_string()))?,
    );

    let client = WaddleAiSandboxClient::new(&server_url)?;

    // Proactive credential rotation when within ROTATE_LEAD_SECS of expiry.
    let now = now_epoch_s();
    if let Some(exp) = cred_expires_at
        && now.saturating_add(ROTATE_LEAD_SECS) >= exp
        && let Ok(rot) = client.rotate_credential(&cred).await
    {
        // Store pending credential durably BEFORE using it, per machine API spec.
        if rt
            .host
            .secrets()
            .set(PENDING_CREDENTIAL_SECRET_KEY, rot.credential.as_bytes())
            .await
            .is_ok()
        {
            let new_cred = Zeroizing::new(rot.credential);
            if rt
                .host
                .secrets()
                .set(CREDENTIAL_SECRET_KEY, new_cred.as_bytes())
                .await
                .is_ok()
            {
                cred = new_cred;
                let mut st = rt.state.lock().await;
                st.credential_expires_at_epoch_s = parse_iso8601_utc_secs(&rot.expires_at);
                let _ = st.save(&rt.data_dir);
            }
        }
    }

    let sync_res = match client.sync(&cred, if_none_match.as_deref()).await {
        Err(ApiFailure::Unauthorized { .. }) => {
            // If a pending credential from an interrupted rotation exists, promote and retry once.
            if let Ok(pending_bytes) = rt.host.secrets().get(PENDING_CREDENTIAL_SECRET_KEY).await
                && let Ok(pending_str) = String::from_utf8(pending_bytes)
            {
                let pending = Zeroizing::new(pending_str);
                if rt
                    .host
                    .secrets()
                    .set(CREDENTIAL_SECRET_KEY, pending.as_bytes())
                    .await
                    .is_ok()
                {
                    let _ = rt
                        .host
                        .secrets()
                        .delete(PENDING_CREDENTIAL_SECRET_KEY)
                        .await;
                    cred = pending;
                    client.sync(&cred, if_none_match.as_deref()).await
                } else {
                    Err(ApiFailure::Unauthorized {
                        message: "Invalid machine credential".to_string(),
                    })
                }
            } else {
                Err(ApiFailure::Unauthorized {
                    message: "Invalid machine credential".to_string(),
                })
            }
        }
        other => other,
    };

    match sync_res {
        Ok(SyncOutcome::Modified { data, http_etag }) => {
            {
                let mut st = rt.state.lock().await;
                st.policy = Some(data.policy.clone());
                st.etag = Some(data.etag);
                st.http_etag = http_etag;
                st.poll_interval_s = data.poll_interval_s.max(5);
                st.max_stale_s = data.max_stale_s.max(60);
                st.last_sync_epoch_s = Some(now_epoch_s());
                st.revoked = false;
                st.last_error = None;
                st.pending_stops = data.stop_sandbox_ids.into_iter().collect();
                st.save(&rt.data_dir)?;
            }
            let snap = build_policy_snapshot(rt).await;
            *rt.shared_policy.write().await = snap.policy;

            rt.metrics.sync_total.with_label_values(&["ok"]).inc();
        }
        Ok(SyncOutcome::NotModified) => {
            let mut st = rt.state.lock().await;
            st.last_sync_epoch_s = Some(now_epoch_s());
            st.last_error = None;
            st.save(&rt.data_dir)?;

            rt.metrics
                .sync_total
                .with_label_values(&["not_modified"])
                .inc();
        }
        Err(ApiFailure::MachineRevoked) => {
            {
                let mut st = rt.state.lock().await;
                st.revoked = true;
                st.set_last_error(Some("machine revoked"));
                st.save(&rt.data_dir)?;
            }
            {
                let mut proxies = rt.proxies.lock().await;
                for (_, proxy) in proxies.drain() {
                    proxy.stop();
                }
            }
            {
                let mut inv = rt.inventory.lock().await;
                for rec in inv.list() {
                    if rec.state == "running" {
                        inv.request_stop(&rec.sandbox_id);
                    }
                }
                inv.save(&rt.data_dir)?;
            }
            rt.metrics.sync_total.with_label_values(&["revoked"]).inc();
            return Err(AiSandboxError::Revoked);
        }
        Err(fail) => {
            let mut st = rt.state.lock().await;
            st.set_last_error(Some(&fail.to_string()));
            st.save(&rt.data_dir)?;
            rt.metrics.sync_total.with_label_values(&["error"]).inc();
            return Err(AiSandboxError::Client(fail.to_string()));
        }
    }

    rt.metrics
        .sync_latency_seconds
        .observe(start.elapsed().as_secs_f64());

    // Report status snapshot (sequential locks, never nested).
    let status_req = {
        let (applied_etag, last_error) = {
            let st = rt.state.lock().await;
            (st.etag.clone(), st.last_error.clone())
        };
        let sandboxes = {
            let inv = rt.inventory.lock().await;
            inv.status_snapshot()
        };
        StatusReportRequest {
            applied_etag,
            last_error,
            sandboxes,
        }
    };
    let _ = client.report_status(&cred, &status_req).await;

    // Drain audit queue in bounded batches, splitting on 413 and dropping bad 400 batches.
    let mut batch_limit = MAX_AUDIT_BATCH_EVENTS;
    loop {
        let (batch, dropped) = {
            let q = rt.audit_queue.lock().await;
            q.peek_batch_limited(batch_limit, MAX_AUDIT_BATCH_BYTES)
        };
        if batch.is_empty() && dropped == 0 {
            break;
        }
        match client.upload_audit(&cred, &batch, dropped).await {
            Ok(_) => {
                let mut q = rt.audit_queue.lock().await;
                q.ack_batch(batch.len())?;
                rt.metrics.audit_queue_depth.set(q.len() as i64);
                batch_limit = MAX_AUDIT_BATCH_EVENTS;
                if q.is_empty() {
                    break;
                }
            }
            Err(ApiFailure::PayloadTooLarge { .. }) if batch.len() > 1 => {
                batch_limit = (batch.len() / 2).max(1);
            }
            Err(ApiFailure::InvalidField { .. }) => {
                let mut q = rt.audit_queue.lock().await;
                q.drop_rejected_batch(batch.len())?;
                rt.metrics.audit_queue_depth.set(q.len() as i64);
                if q.is_empty() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    Ok(())
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

fn current_flags(rt: &ModuleRuntime) -> ResolvedFlags {
    ResolvedFlags::from_license(rt.host.license().as_ref())
}

fn runtime_bin_dir(rt: &ModuleRuntime) -> PathBuf {
    rt.config
        .runtime_bin_dir
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| rt.data_dir.join("bin"))
}

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use penguin_sdk::{EventSink, LogLevel, Logger, Metrics, MetricsError, SecretStore};
    use std::sync::Mutex as StdMutex;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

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
    async fn enroll_sync_status_and_unenroll_lifecycle() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/ai-sandbox/agent/enroll"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "status": "success",
                "data": {
                    "machine_id": "11111111-1111-4111-8111-111111111111",
                    "credential": "wasm_tok123",
                    "expires_at": "2027-03-25T10:00:00Z"
                }
            })))
            .mount(&server)
            .await;

        let effective = EffectivePolicy::default();
        Mock::given(method("GET"))
            .and(path("/api/v1/ai-sandbox/agent/sync"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"http-etag-1\"")
                    .set_body_json(serde_json::json!({
                        "status": "success",
                        "data": {
                            "policy": effective,
                            "etag": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "poll_interval_s": 300,
                            "max_stale_s": 604800,
                            "stop_sandbox_ids": []
                        }
                    })),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/v1/ai-sandbox/agent/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "data": { "recorded": 0 }
            })))
            .mount(&server)
            .await;

        let dir = TempDir::new().unwrap();
        let host = make_host(&dir);
        let module = AiSandboxModule::new();
        assert_eq!(module.info().name, "penguin-ai-sandbox");
        assert!(module.info().license_feature.is_empty());

        module.init(host.clone()).await.unwrap();
        let mid = module
            .enroll(&server.uri(), "wase_enroll", "dev-box")
            .await
            .unwrap();
        assert_eq!(mid, "11111111-1111-4111-8111-111111111111");

        let res = module
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        let snap: PolicySnapshot = serde_json::from_slice(&res.json).unwrap();
        assert!(snap.managed);
        assert!(snap.allow_new_sandboxes);

        module.unenroll().await.unwrap();
        let res2 = module
            .dispatch(
                &["policy".to_string(), "show".to_string()],
                &HashMap::new(),
                &[],
            )
            .await
            .unwrap();
        let snap2: PolicySnapshot = serde_json::from_slice(&res2.json).unwrap();
        assert!(!snap2.managed);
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
        let module = AiSandboxModule::new();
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
        let module = AiSandboxModule::new();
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
        let module = AiSandboxModule::new();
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

        // Broken overlay must fail closed in unmanaged mode too.
        let bad_ov = dir.path().join("bad_overlay.yaml");
        std::fs::write(&bad_ov, "replace: true\n").unwrap();
        let cfg = format!("local_overlays: [\"{}\"]\n", bad_ov.display());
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
        let module = AiSandboxModule::new();
        module.init(host).await.unwrap();
        let rt = module.rt().unwrap();
        let handler = RuntimeIpcHandler { rt: Arc::clone(rt) };

        let resp = handler
            .handle(IpcRequest::RegisterSandbox {
                sandbox_id: "sbx-proxy-1".to_string(),
                agent: "claude".to_string(),
                started_at: "2026-12-26T10:00:00Z".to_string(),
                pid: Some(1234),
            })
            .await;
        match resp {
            IpcResponse::Registered { egress_proxy_addr } => {
                assert!(egress_proxy_addr.starts_with("127.0.0.1:"));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let stop_resp = handler
            .handle(IpcRequest::UpdateSandboxState {
                sandbox_id: "sbx-proxy-1".to_string(),
                state: "stopped".to_string(),
            })
            .await;
        assert!(matches!(stop_resp, IpcResponse::Ok));
    }

    #[tokio::test]
    async fn module_commands_ipc_and_sync_error_paths_work_end_to_end() {
        let dir = TempDir::new().unwrap();
        let ov_path = dir.path().join("good_ov.yaml");
        std::fs::write(&ov_path, "resources:\n  cpus: 2\n").unwrap();
        let cfg = format!(
            "local_overlays: [\"{}\"]\nauto_install_runtime: false\n",
            ov_path.display()
        );

        let host = Arc::new(TestHost {
            dir: dir.path().to_path_buf(),
            secrets: Arc::new(TestSecrets::default()),
            metrics: Arc::new(TestMetrics {
                registry: prometheus::Registry::new(),
            }),
            config: cfg.into_bytes(),
        });
        let module = AiSandboxModule::new();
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
            .handle(IpcRequest::CheckFsAccess {
                path: "/etc/passwd".to_string(),
                home_dir: None,
            })
            .await;
        assert!(matches!(fs_resp, IpcResponse::FsDecision { .. }));

        let mcp_resp = handler
            .handle(IpcRequest::PlanMcpIsolation {
                mode: crate::plugins::McpIsolationMode::Os,
                extra_ro: vec!["/opt/docs".to_string()],
                extra_rw: vec![],
                ports: vec![443],
            })
            .await;
        assert!(matches!(mcp_resp, IpcResponse::McpPlan { .. }));

        let broker_resp = handler
            .handle(IpcRequest::BrokerCall {
                request: penguin_sdk::BrokerRequest::GitSign {
                    payload: b"tree 123\n\nmsg".to_vec(),
                },
            })
            .await;
        assert!(matches!(broker_resp, IpcResponse::Broker { .. }));

        let audit_resp = handler
            .handle(IpcRequest::RecordAudit {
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
            })
            .await;
        assert!(matches!(audit_resp, IpcResponse::Ok));

        module.stop().await.unwrap();
    }
}
