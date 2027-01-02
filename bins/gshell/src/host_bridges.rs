//! Per-sandbox host bridges supervised in-process inside the `gshell` launcher.
//!
//! Replaces `gshelld`'s per-sandbox listener threads. Every listener runs under
//! the calling user's own UID, chains all outbound guest traffic upstream through
//! `penguin-ai-sandbox`'s `SandboxEgressProxy`, forwards audit events via
//! `RecordAudit`, polls `GetPolicy` for live clamp updates and stop signals, and
//! reports `UpdateSandboxState { state: "stopped" }` on teardown.

use penguin_sandbox_core::ai_sandbox_ipc::{
    AiSandboxAuditEvent, AiSandboxPolicySnapshot, AiSandboxRequest, AiSandboxResponse,
    McpIsolationMode as IpcMcpIsolationMode, McpOsIsolationPlan as IpcMcpOsIsolationPlan,
    apply_managed_snapshot_to_manifest, feature_flags_from_resolved, send_ai_sandbox_request,
};
use penguin_sandbox_core::crypto::random_bytes_32;
use penguin_sandbox_core::flags::FeatureFlags;
use penguin_sandbox_core::git_cred::{
    GitCredConfig, GitCredHandle, start_tcp_git_cred_bridge, start_uds_git_cred_bridge,
};
use penguin_sandbox_core::git_sign::{
    GitSignBridgeConfig, GitSignHandle, start_tcp_git_sign_bridge, start_uds_git_sign_bridge,
};
use penguin_sandbox_core::kube_proxy::{
    KubeProxyConfig, KubeProxyHandle, find_host_kube_proxy,
    render_sandbox_kubeconfig_seed_or_empty, resolve_host_kubeconfig_paths,
    start_tcp_kube_proxy_bridge, start_uds_kube_proxy_bridge, write_kube_seed_atomic,
};
use penguin_sandbox_core::mcp_bridge::{
    McpBridgeConfig, McpBridgeHandle, McpGatewayConfig, find_host_mcp_http_bridge,
    find_host_safe_fetch_mcp, start_tcp_mcp_bridge, start_tcp_mcp_gateway, start_uds_mcp_bridge,
    start_uds_mcp_gateway,
};
use penguin_sandbox_core::orca_bot_proxy::{
    OrcaBotMcpConfig, OrcaBotMcpHandle, OrcaBotRpcConfig, OrcaBotRpcHandle, OrcaBotSessionContext,
    find_host_orca_cli, read_host_orca_runtime, start_tcp_orca_bot_mcp_bridge,
    start_tcp_orca_bot_rpc_bridge, start_uds_orca_bot_mcp_bridge, start_uds_orca_bot_rpc_bridge,
};
use penguin_sandbox_core::peer_cred::ensure_user_scoped_dir;
use penguin_sandbox_core::policy::{
    GitCredentialPolicy, KubernetesPolicy, McpIsolationMode, McpServerRule, OrcaBotPolicy,
    PolicyManifest,
};
use penguin_sandbox_core::proxy::{
    AuditEvent as ProxyAuditEvent, EgressProxyHandle, ProxySessionConfig, UpstreamProxyConfig,
    start_tcp_proxy, start_uds_proxy,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default interval between background `GetPolicy` polls.
pub const DEFAULT_POLICY_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Sleep slice inside the policy-watch loop so teardown reacts promptly.
const WATCH_SLEEP_SLICE: Duration = Duration::from_millis(50);
/// Maximum audit events forwarded per `RecordAudit` IPC request.
const AUDIT_BATCH_LIMIT: usize = 64;

const MAX_EVENT_HOST: usize = 255;
const MAX_EVENT_REASON: usize = 255;
const MAX_EVENT_RULE: usize = 300;
const MAX_EVENT_BINARY: usize = 4096;

/// Configuration required to start all per-sandbox host bridges inside `gshell`.
pub struct HostBridgesConfig {
    /// Registered sandbox identifier (`gs-...`).
    pub sandbox_id: String,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Enforce `GSHELL_ENC_V1` + HMAC authentication on local bridge listeners.
    pub require_hmac: bool,
    /// When `Some`, bind loopback TCP listeners instead of Unix domain sockets (macOS).
    pub listen_tcp: Option<String>,
    /// User-scoped `0700` directory holding per-sandbox bridge sockets.
    pub socket_dir: PathBuf,
    /// User-scoped state directory holding `kube-seed` and `kube-internal` subtrees.
    pub state_dir: PathBuf,
    /// Local compiled policy manifest prior to managed clamping (re-clamped on reload).
    pub base_policy: PolicyManifest,
    /// Initial policy snapshot returned by `penguin-ai-sandbox`.
    pub initial_snapshot: AiSandboxPolicySnapshot,
    /// `penguin-ai-sandbox` Unix domain socket path.
    pub ai_sandbox_sock: PathBuf,
    /// Upstream `SandboxEgressProxy` loopback address (`127.0.0.1:<port>`).
    pub upstream_proxy_addr: String,
    /// Per-sandbox bearer token returned by `RegisterSandbox`.
    pub upstream_proxy_token: String,
    /// Host-only Orca bot session context (only set for Orca bot sessions).
    pub orca_bot: Option<OrcaBotSessionContext>,
    /// Shared flag raised when `penguin-ai-sandbox` lists `sandbox_id` in `stop_sandbox_ids`.
    pub stop_requested: Arc<AtomicBool>,
    /// Polling cadence for `GetPolicy` and `RecordAudit` drains.
    pub poll_interval: Duration,
}

/// Bound local bridge endpoints exposed to the guest runtime compiler.
#[derive(Debug, Clone, Default)]
pub struct HostBridgesEndpoints {
    /// Local egress proxy UDS path (Linux).
    pub egress_uds: Option<PathBuf>,
    /// Local egress proxy loopback TCP address (macOS).
    pub egress_tcp: Option<SocketAddr>,
    /// Safe-fetch MCP bridge UDS path.
    pub mcp_uds: Option<PathBuf>,
    /// Safe-fetch MCP bridge TCP address.
    pub mcp_tcp: Option<SocketAddr>,
    /// Multiplexed MCP gateway UDS path.
    pub mcp_gateway_uds: Option<PathBuf>,
    /// Multiplexed MCP gateway TCP address.
    pub mcp_gateway_tcp: Option<SocketAddr>,
    /// Host git signing bridge UDS path.
    pub git_sign_uds: Option<PathBuf>,
    /// Host git signing bridge TCP address.
    pub git_sign_tcp: Option<SocketAddr>,
    /// Host Kubernetes API proxy UDS path.
    pub kube_proxy_uds: Option<PathBuf>,
    /// Host Kubernetes API proxy TCP address.
    pub kube_proxy_tcp: Option<SocketAddr>,
    /// Directory containing credential-free live `kubeconfig.seed`.
    pub kube_seed_dir: Option<PathBuf>,
    /// Host Orca bot RPC bridge UDS path.
    pub orca_bot_rpc_uds: Option<PathBuf>,
    /// Host Orca bot RPC bridge TCP address.
    pub orca_bot_rpc_tcp: Option<SocketAddr>,
    /// Host Orca bot MCP bridge UDS path.
    pub orca_bot_mcp_uds: Option<PathBuf>,
    /// Host Orca bot MCP bridge TCP address.
    pub orca_bot_mcp_tcp: Option<SocketAddr>,
    /// Initial Orca runtime ID advertised to bot sessions.
    pub orca_bot_runtime_id: Option<String>,
    /// Host git credential proxy UDS path.
    pub git_cred_uds: Option<PathBuf>,
    /// Host git credential proxy TCP address.
    pub git_cred_tcp: Option<SocketAddr>,
}

/// Shared handles updated by the background policy-watch thread.
struct HotReloadHandles {
    proxy: Option<Arc<EgressProxyHandle>>,
    mcp_gateway: Option<Arc<McpBridgeHandle>>,
    kube_proxy: Option<Arc<KubeProxyHandle>>,
    orca_bot_rpc: Option<Arc<OrcaBotRpcHandle>>,
    orca_bot_mcp: Option<Arc<OrcaBotMcpHandle>>,
    git_cred: Option<Arc<GitCredHandle>>,
}

/// Supervisor owning all per-sandbox host bridges, audit draining, and policy polling.
pub struct HostBridges {
    sandbox_id: String,
    ai_sandbox_sock: PathBuf,
    socket_dir: PathBuf,
    endpoints: HostBridgesEndpoints,
    shared_audit: Arc<Mutex<Vec<ProxyAuditEvent>>>,
    stop_requested: Arc<AtomicBool>,
    watch_stop: Arc<AtomicBool>,
    watch_thread: Mutex<Option<JoinHandle<()>>>,
    proxy: Option<Arc<EgressProxyHandle>>,
    mcp_bridge: Option<McpBridgeHandle>,
    mcp_gateway: Option<Arc<McpBridgeHandle>>,
    git_sign: Option<GitSignHandle>,
    kube_proxy: Option<Arc<KubeProxyHandle>>,
    orca_bot_rpc: Option<Arc<OrcaBotRpcHandle>>,
    orca_bot_mcp: Option<Arc<OrcaBotMcpHandle>>,
    git_cred: Option<Arc<GitCredHandle>>,
    stopped: bool,
}

impl HostBridges {
    /// Starts all policy-permitted bridges chained upstream to `penguin-ai-sandbox`.
    pub fn start(cfg: HostBridgesConfig) -> Result<Self, String> {
        ensure_user_scoped_dir(&cfg.socket_dir)?;

        let effective_policy =
            apply_managed_snapshot_to_manifest(&cfg.base_policy, &cfg.initial_snapshot)?;
        let flags = feature_flags_from_resolved(&cfg.initial_snapshot.flags);
        let shared_audit: Arc<Mutex<Vec<ProxyAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let is_tcp = cfg.listen_tcp.is_some();

        let mut endpoints = HostBridgesEndpoints::default();
        let enabled_mcp_servers = effective_policy.enabled_mcp_servers();
        let kube_policy = effective_policy.kubernetes.clone();
        let orca_bot_policy = effective_policy.orca_bot.clone();
        let git_cred_policy = effective_policy.git_credentials.clone();

        // 1. Egress proxy chained upstream through penguin-ai-sandbox's SandboxEgressProxy.
        let proxy_cfg = ProxySessionConfig {
            sandbox_id: cfg.sandbox_id.clone(),
            policy: Arc::new(effective_policy),
            hmac_secret: cfg.hmac_secret.clone(),
            require_hmac: cfg.require_hmac,
            flags: flags.clone(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: Some(UpstreamProxyConfig {
                addr: cfg.upstream_proxy_addr.clone(),
                bearer_token: cfg.upstream_proxy_token.clone(),
                send_binary_header: true,
            }),
        };

        let proxy_handle = match cfg.listen_tcp.as_deref() {
            Some(tcp_str) => {
                let tcp_addr: SocketAddr = tcp_str.parse().map_err(|err| {
                    let _ = fs::remove_dir_all(&cfg.socket_dir);
                    format!("invalid listen_tcp '{tcp_str}': {err}")
                })?;
                let h = start_tcp_proxy(tcp_addr, proxy_cfg, Some(Arc::clone(&shared_audit)))
                    .map_err(|err| {
                        let _ = fs::remove_dir_all(&cfg.socket_dir);
                        format!("failed to start TCP egress proxy: {err}")
                    })?;
                endpoints.egress_tcp = h.local_tcp_addr();
                Arc::new(h)
            }
            None => {
                let uds_path = cfg.socket_dir.join("egress.sock");
                let h = start_uds_proxy(&uds_path, proxy_cfg, Some(Arc::clone(&shared_audit)))
                    .map_err(|err| {
                        let _ = fs::remove_dir_all(&cfg.socket_dir);
                        format!("failed to start UDS egress proxy: {err}")
                    })?;
                endpoints.egress_uds = h.uds_path().map(Path::to_path_buf).or(Some(uds_path));
                Arc::new(h)
            }
        };

        // 2. Safe-fetch MCP bridge.
        let mcp_bridge = if let Some(mcp_binary) = find_host_safe_fetch_mcp() {
            let mcp_cfg = McpBridgeConfig {
                sandbox_id: cfg.sandbox_id.clone(),
                hmac_secret: cfg.hmac_secret.clone(),
                mcp_binary,
                max_concurrent: 8,
            };
            let res = if is_tcp {
                let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                start_tcp_mcp_bridge(addr, mcp_cfg).inspect(|h| {
                    endpoints.mcp_tcp = h.local_tcp_addr();
                })
            } else {
                let mcp_sock = cfg.socket_dir.join("mcp.sock");
                start_uds_mcp_bridge(&mcp_sock, mcp_cfg).inspect(|h| {
                    endpoints.mcp_uds = h.uds_path().map(Path::to_path_buf).or(Some(mcp_sock));
                })
            };
            match res {
                Ok(h) => Some(h),
                Err(err) => {
                    proxy_handle.shutdown();
                    let _ = fs::remove_dir_all(&cfg.socket_dir);
                    return Err(format!("failed to start MCP bridge: {err}"));
                }
            }
        } else {
            None
        };

        // 3. Multiplexed host MCP gateway (`mcp_servers:`).
        let mcp_gateway = if flags.mcp_gateway_enabled() {
            let gw_cfg = McpGatewayConfig {
                sandbox_id: cfg.sandbox_id.clone(),
                hmac_secret: cfg.hmac_secret.clone(),
                servers: enabled_mcp_servers,
                http_bridge_binary: find_host_mcp_http_bridge(),
                max_concurrent: 16,
            };
            let res = if is_tcp {
                let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                start_tcp_mcp_gateway(addr, gw_cfg).inspect(|h| {
                    endpoints.mcp_gateway_tcp = h.local_tcp_addr();
                })
            } else {
                let gw_sock = cfg.socket_dir.join("mcp-gateway.sock");
                start_uds_mcp_gateway(&gw_sock, gw_cfg).inspect(|h| {
                    endpoints.mcp_gateway_uds =
                        h.uds_path().map(Path::to_path_buf).or(Some(gw_sock));
                })
            };
            match res {
                Ok(h) => Some(Arc::new(h)),
                Err(err) => {
                    if let Some(m) = mcp_bridge {
                        m.shutdown();
                    }
                    proxy_handle.shutdown();
                    let _ = fs::remove_dir_all(&cfg.socket_dir);
                    return Err(format!("failed to start MCP gateway: {err}"));
                }
            }
        } else {
            None
        };

        // 4. Host git commit/tag signing bridge.
        let git_sign = if flags.git_sign_enabled() {
            let gs_cfg = GitSignBridgeConfig {
                sandbox_id: cfg.sandbox_id.clone(),
                hmac_secret: cfg.hmac_secret.clone(),
                max_concurrent: 2,
            };
            let res = if is_tcp {
                let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                start_tcp_git_sign_bridge(addr, gs_cfg, Some(Arc::clone(&shared_audit))).inspect(
                    |h| {
                        endpoints.git_sign_tcp = h.local_tcp_addr();
                    },
                )
            } else {
                let gs_sock = cfg.socket_dir.join("git-sign.sock");
                start_uds_git_sign_bridge(&gs_sock, gs_cfg, Some(Arc::clone(&shared_audit)))
                    .inspect(|h| {
                        endpoints.git_sign_uds =
                            h.uds_path().map(Path::to_path_buf).or(Some(gs_sock));
                    })
            };
            match res {
                Ok(h) => Some(h),
                Err(err) => {
                    if let Some(g) = mcp_gateway {
                        g.shutdown();
                    }
                    if let Some(m) = mcp_bridge {
                        m.shutdown();
                    }
                    proxy_handle.shutdown();
                    let _ = fs::remove_dir_all(&cfg.socket_dir);
                    return Err(format!("failed to start git-sign bridge: {err}"));
                }
            }
        } else {
            None
        };

        // 5. Host Kubernetes API proxy + live kubeconfig.seed hot-sync.
        let kube_proxy = if flags.kube_proxy_enabled() && kube_policy.enabled {
            if let Some(kube_proxy_binary) = find_host_kube_proxy() {
                let kubeconfig_paths = resolve_host_kubeconfig_paths();
                let seed_dir = cfg.state_dir.join("kube-seed").join(&cfg.sandbox_id);
                let seed_ok = match render_sandbox_kubeconfig_seed_or_empty(
                    &kubeconfig_paths,
                    &kube_policy,
                ) {
                    Ok((seed_yaml, _count)) => {
                        match write_kube_seed_atomic(&seed_dir, &seed_yaml) {
                            Ok(_) => true,
                            Err(err) => {
                                tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed writing initial kubeconfig.seed");
                                false
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed inspecting host kubeconfig; writing empty live kubeconfig.seed");
                        write_kube_seed_atomic(
                            &seed_dir,
                            "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
                        )
                        .is_ok()
                    }
                };
                let internal_dir = cfg.state_dir.join("kube-internal").join(&cfg.sandbox_id);
                let seed_dir_opt = seed_ok.then_some(seed_dir.clone());
                let kp_cfg = KubeProxyConfig {
                    sandbox_id: cfg.sandbox_id.clone(),
                    hmac_secret: cfg.hmac_secret.clone(),
                    policy: kube_policy,
                    internal_dir,
                    seed_dir: seed_dir_opt.clone(),
                    kube_proxy_binary,
                    kubeconfig_paths,
                    max_concurrent: 32,
                };
                let res = if is_tcp {
                    let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                    start_tcp_kube_proxy_bridge(addr, kp_cfg, Some(Arc::clone(&shared_audit)))
                        .inspect(|h| {
                            endpoints.kube_proxy_tcp = h.local_tcp_addr();
                            endpoints.kube_seed_dir = seed_dir_opt.clone();
                        })
                } else {
                    let kp_sock = cfg.socket_dir.join("kube.sock");
                    start_uds_kube_proxy_bridge(&kp_sock, kp_cfg, Some(Arc::clone(&shared_audit)))
                        .inspect(|h| {
                            endpoints.kube_proxy_uds =
                                h.uds_path().map(Path::to_path_buf).or(Some(kp_sock));
                            endpoints.kube_seed_dir = seed_dir_opt.clone();
                        })
                };
                match res {
                    Ok(h) => Some(Arc::new(h)),
                    Err(err) => {
                        let _ = fs::remove_dir_all(&seed_dir);
                        tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed starting kube-proxy bridge");
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        // 6. Orca bot RPC and MCP bridge (bot sessions only).
        let (orca_bot_rpc, orca_bot_mcp) = if let Some(bot_ctx) = cfg.orca_bot.as_ref() {
            if flags.orca_bot_bridge_enabled() && orca_bot_policy.enabled {
                let udp = PathBuf::from(&bot_ctx.user_data_path);
                let initial_runtime_id = read_host_orca_runtime(&udp)
                    .map(|rt| rt.runtime_id)
                    .ok()
                    .or_else(|| bot_ctx.runtime_source_incarnation.clone())
                    .unwrap_or_else(|| "gshell-orca-bot".to_string());
                let rpc_cfg = OrcaBotRpcConfig {
                    sandbox_id: cfg.sandbox_id.clone(),
                    hmac_secret: cfg.hmac_secret.clone(),
                    policy: orca_bot_policy.clone(),
                    user_data_path: udp.clone(),
                    initial_runtime_id: initial_runtime_id.clone(),
                };
                let rpc_res = if is_tcp {
                    let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                    start_tcp_orca_bot_rpc_bridge(addr, rpc_cfg, Some(Arc::clone(&shared_audit)))
                        .inspect(|h| {
                            endpoints.orca_bot_rpc_tcp = h.local_tcp_addr();
                        })
                } else {
                    let rpc_sock = cfg.socket_dir.join("orca-bot-rpc.sock");
                    start_uds_orca_bot_rpc_bridge(
                        &rpc_sock,
                        rpc_cfg,
                        Some(Arc::clone(&shared_audit)),
                    )
                    .inspect(|h| {
                        endpoints.orca_bot_rpc_uds =
                            h.uds_path().map(Path::to_path_buf).or(Some(rpc_sock));
                    })
                };
                let rpc_handle = match rpc_res {
                    Ok(h) => {
                        endpoints.orca_bot_runtime_id = Some(initial_runtime_id);
                        Some(Arc::new(h))
                    }
                    Err(err) => {
                        tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed starting orca-bot RPC bridge");
                        None
                    }
                };

                let mcp_handle = if orca_bot_policy.allow_bot_mcps {
                    let real_cli_path =
                        find_host_orca_cli(bot_ctx.real_cli_path.as_deref(), Some(&udp));
                    let mcp_cfg = OrcaBotMcpConfig {
                        sandbox_id: cfg.sandbox_id.clone(),
                        hmac_secret: cfg.hmac_secret.clone(),
                        policy: orca_bot_policy,
                        context: bot_ctx.clone(),
                        real_cli_path,
                    };
                    let mcp_res = if is_tcp {
                        let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                        start_tcp_orca_bot_mcp_bridge(
                            addr,
                            mcp_cfg,
                            Some(Arc::clone(&shared_audit)),
                        )
                        .inspect(|h| {
                            endpoints.orca_bot_mcp_tcp = h.local_tcp_addr();
                        })
                    } else {
                        let mcp_sock = cfg.socket_dir.join("orca-bot-mcp.sock");
                        start_uds_orca_bot_mcp_bridge(
                            &mcp_sock,
                            mcp_cfg,
                            Some(Arc::clone(&shared_audit)),
                        )
                        .inspect(|h| {
                            endpoints.orca_bot_mcp_uds =
                                h.uds_path().map(Path::to_path_buf).or(Some(mcp_sock));
                        })
                    };
                    match mcp_res {
                        Ok(h) => Some(Arc::new(h)),
                        Err(err) => {
                            tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed starting orca-bot MCP bridge");
                            None
                        }
                    }
                } else {
                    None
                };
                (rpc_handle, mcp_handle)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        // 7. Host git credential proxy.
        let git_cred = if flags.git_cred_enabled() && git_cred_policy.enabled {
            let gc_cfg = GitCredConfig::new(
                cfg.sandbox_id.clone(),
                cfg.hmac_secret.clone(),
                git_cred_policy,
            );
            let res = if is_tcp {
                let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
                start_tcp_git_cred_bridge(addr, gc_cfg, Some(Arc::clone(&shared_audit))).inspect(
                    |h| {
                        endpoints.git_cred_tcp = h.local_tcp_addr();
                    },
                )
            } else {
                let gc_sock = cfg.socket_dir.join("git-cred.sock");
                start_uds_git_cred_bridge(&gc_sock, gc_cfg, Some(Arc::clone(&shared_audit)))
                    .inspect(|h| {
                        endpoints.git_cred_uds =
                            h.uds_path().map(Path::to_path_buf).or(Some(gc_sock));
                    })
            };
            match res {
                Ok(h) => Some(Arc::new(h)),
                Err(err) => {
                    tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "failed starting git-cred bridge");
                    None
                }
            }
        } else {
            None
        };

        // 8. Background policy-watch / stop-signal / audit-drain thread.
        let watch_stop = Arc::new(AtomicBool::new(false));
        let watch_stop_bg = Arc::clone(&watch_stop);
        let stop_req_bg = Arc::clone(&cfg.stop_requested);
        let audit_bg = Arc::clone(&shared_audit);
        let sock_bg = cfg.ai_sandbox_sock.clone();
        let sb_id_bg = cfg.sandbox_id.clone();
        let base_policy_bg = cfg.base_policy;
        let poll_interval = if cfg.poll_interval.is_zero() {
            DEFAULT_POLICY_POLL_INTERVAL
        } else {
            cfg.poll_interval
        };
        let mut last_snapshot = cfg.initial_snapshot;
        let hot_handles = HotReloadHandles {
            proxy: Some(Arc::clone(&proxy_handle)),
            mcp_gateway: mcp_gateway.as_ref().map(Arc::clone),
            kube_proxy: kube_proxy.as_ref().map(Arc::clone),
            orca_bot_rpc: orca_bot_rpc.as_ref().map(Arc::clone),
            orca_bot_mcp: orca_bot_mcp.as_ref().map(Arc::clone),
            git_cred: git_cred.as_ref().map(Arc::clone),
        };

        let watch_thread = thread::spawn(move || {
            while !watch_stop_bg.load(Ordering::SeqCst) {
                let deadline = Instant::now() + poll_interval;
                while Instant::now() < deadline {
                    if watch_stop_bg.load(Ordering::SeqCst) {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    thread::sleep(rem.min(WATCH_SLEEP_SLICE));
                }
                if watch_stop_bg.load(Ordering::SeqCst) {
                    return;
                }

                let _ = drain_and_forward_audit(&sock_bg, &sb_id_bg, &audit_bg);

                match send_ai_sandbox_request(&sock_bg, &AiSandboxRequest::GetPolicy) {
                    Ok(AiSandboxResponse::Policy { snapshot }) => {
                        if snapshot.stop_sandbox_ids.iter().any(|id| id == &sb_id_bg) {
                            tracing::info!(
                                sandbox_id = %sb_id_bg,
                                "penguin-ai-sandbox requested sandbox stop"
                            );
                            stop_req_bg.store(true, Ordering::SeqCst);
                        }
                        let changed = snapshot.etag != last_snapshot.etag
                            || snapshot.managed != last_snapshot.managed
                            || snapshot.policy != last_snapshot.policy
                            || snapshot.flags != last_snapshot.flags;
                        if changed {
                            apply_live_reload(&sb_id_bg, &base_policy_bg, &snapshot, &hot_handles);
                            last_snapshot = *snapshot;
                        }
                    }
                    Ok(AiSandboxResponse::Error { message }) => {
                        tracing::warn!(
                            sandbox_id = %sb_id_bg,
                            error = %message,
                            "penguin-ai-sandbox GetPolicy returned error during watch"
                        );
                    }
                    Ok(other) => {
                        tracing::warn!(
                            sandbox_id = %sb_id_bg,
                            response = ?other,
                            "unexpected response from penguin-ai-sandbox GetPolicy"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            sandbox_id = %sb_id_bg,
                            error = %err,
                            "failed polling penguin-ai-sandbox GetPolicy"
                        );
                    }
                }
            }
        });

        Ok(Self {
            sandbox_id: cfg.sandbox_id,
            ai_sandbox_sock: cfg.ai_sandbox_sock,
            socket_dir: cfg.socket_dir,
            endpoints,
            shared_audit,
            stop_requested: cfg.stop_requested,
            watch_stop,
            watch_thread: Mutex::new(Some(watch_thread)),
            proxy: Some(proxy_handle),
            mcp_bridge,
            mcp_gateway,
            git_sign,
            kube_proxy,
            orca_bot_rpc,
            orca_bot_mcp,
            git_cred,
            stopped: false,
        })
    }

    /// Returns the local bridge socket/TCP endpoints for guest runtime compilation.
    pub fn endpoints(&self) -> &HostBridgesEndpoints {
        &self.endpoints
    }

    /// Returns the shared stop signal flag set when `penguin-ai-sandbox` requests termination.
    pub fn stop_requested(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_requested)
    }

    /// Stops all bridges, joins the policy-watch thread, drains audit events, and marks the sandbox stopped.
    pub fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.watch_stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.watch_thread.lock()
            && let Some(thr) = guard.take()
        {
            let _ = thr.join();
        }
        if let Some(gc) = self.git_cred.take() {
            gc.shutdown();
        }
        if let Some(mcp) = self.orca_bot_mcp.take() {
            mcp.shutdown();
        }
        if let Some(rpc) = self.orca_bot_rpc.take() {
            rpc.shutdown();
        }
        if let Some(kp) = self.kube_proxy.take() {
            kp.shutdown();
        }
        if let Some(gs) = self.git_sign.take() {
            gs.shutdown();
        }
        if let Some(gw) = self.mcp_gateway.take() {
            gw.shutdown();
        }
        if let Some(m) = self.mcp_bridge.take() {
            m.shutdown();
        }
        if let Some(p) = self.proxy.take() {
            p.shutdown();
        }
        let _ = fs::remove_dir_all(&self.socket_dir);

        let _ =
            drain_and_forward_audit(&self.ai_sandbox_sock, &self.sandbox_id, &self.shared_audit);
        if let Err(err) = send_ai_sandbox_request(
            &self.ai_sandbox_sock,
            &AiSandboxRequest::UpdateSandboxState {
                sandbox_id: self.sandbox_id.clone(),
                state: "stopped".to_string(),
            },
        ) {
            tracing::warn!(
                sandbox_id = %self.sandbox_id,
                error = %err,
                "failed reporting sandbox stopped state to penguin-ai-sandbox"
            );
        }
    }
}

impl Drop for HostBridges {
    /// Ensures bridges and background threads are torn down on unwind or early exit.
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Applies a refreshed [`AiSandboxPolicySnapshot`] to all live hot-reloadable bridges.
fn apply_live_reload(
    sandbox_id: &str,
    base_policy: &PolicyManifest,
    snapshot: &AiSandboxPolicySnapshot,
    handles: &HotReloadHandles,
) {
    let flags = feature_flags_from_resolved(&snapshot.flags);
    let clamped = match apply_managed_snapshot_to_manifest(base_policy, snapshot) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(
                sandbox_id = %sandbox_id,
                error = %err,
                "ignoring policy reload that failed managed clamping"
            );
            return;
        }
    };
    if let Some(ref proxy) = handles.proxy {
        proxy.update_policy(Arc::new(clamped.clone()));
    }
    if let Some(ref gw) = handles.mcp_gateway {
        let servers = if flags.mcp_gateway_enabled() {
            clamped.enabled_mcp_servers()
        } else {
            BTreeMap::new()
        };
        gw.update_mcp_servers(servers);
    }
    if let Some(ref kp) = handles.kube_proxy {
        let next_kube = if flags.kube_proxy_enabled() {
            clamped.kubernetes.clone()
        } else {
            KubernetesPolicy {
                enabled: false,
                ..clamped.kubernetes.clone()
            }
        };
        if let Err(err) = kp.update_policy(next_kube) {
            tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed hot-reloading kube-proxy policy");
        }
    }
    let next_orca = if flags.orca_bot_bridge_enabled() {
        clamped.orca_bot.clone()
    } else {
        OrcaBotPolicy {
            enabled: false,
            allow_bot_mcps: false,
            ..clamped.orca_bot.clone()
        }
    };
    if let Some(ref rpc) = handles.orca_bot_rpc {
        rpc.update_policy(next_orca.clone());
    }
    if let Some(ref mcp) = handles.orca_bot_mcp {
        mcp.update_policy(next_orca);
    }
    if let Some(ref gc) = handles.git_cred {
        let next_gc = if flags.git_cred_enabled() {
            clamped.git_credentials.clone()
        } else {
            GitCredentialPolicy {
                enabled: false,
                ..clamped.git_credentials.clone()
            }
        };
        gc.update_policy(next_gc);
    }
}

/// Validates and plans OS confinement for every enabled MCP server via `penguin-ai-sandbox`.
pub fn plan_mcp_isolations(
    sock_path: &Path,
    servers: &BTreeMap<String, McpServerRule>,
    flags: &FeatureFlags,
) -> Result<BTreeMap<String, IpcMcpOsIsolationPlan>, String> {
    let mut plans = BTreeMap::new();
    for (name, rule) in servers {
        let mode = match (flags.mcp_isolation_enabled(), rule.isolation.mode) {
            (true, McpIsolationMode::Os) => IpcMcpIsolationMode::Os,
            _ => IpcMcpIsolationMode::Host,
        };
        let resp = send_ai_sandbox_request(
            sock_path,
            &AiSandboxRequest::PlanMcpIsolation {
                mode,
                extra_ro: rule.isolation.fs_ro.clone(),
                extra_rw: rule.isolation.fs_rw.clone(),
                ports: rule.isolation.allow_tcp_ports.clone(),
                server: Some(name.clone()),
            },
        )?;
        match resp {
            AiSandboxResponse::McpPlan { plan } => {
                if rule.isolation.mode == McpIsolationMode::Os
                    && rule.isolation.compatibility == "hard_requirement"
                    && !plan.effective_enforced
                {
                    return Err(format!(
                        "MCP server '{name}' requires OS isolation (hard_requirement), but penguin-ai-sandbox returned effective_enforced=false"
                    ));
                }
                plans.insert(name.clone(), *plan);
            }
            AiSandboxResponse::Error { message } => {
                return Err(format!(
                    "penguin-ai-sandbox rejected MCP isolation plan for '{name}': {message}"
                ));
            }
            other => {
                return Err(format!(
                    "unexpected response from penguin-ai-sandbox PlanMcpIsolation for '{name}': {other:?}"
                ));
            }
        }
    }
    Ok(plans)
}

/// Drains recorded proxy audit events and sends them to `penguin-ai-sandbox` in bounded batches.
fn drain_and_forward_audit(
    sock_path: &Path,
    sandbox_id: &str,
    shared_audit: &Arc<Mutex<Vec<ProxyAuditEvent>>>,
) -> usize {
    let raw: Vec<ProxyAuditEvent> = match shared_audit.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
    };
    if raw.is_empty() {
        return 0;
    }

    let converted: Vec<AiSandboxAuditEvent> = raw
        .into_iter()
        .filter_map(|ev| convert_proxy_audit_event(ev, sandbox_id))
        .collect();
    let mut sent = 0usize;
    for chunk in converted.chunks(AUDIT_BATCH_LIMIT) {
        let req = AiSandboxRequest::RecordAudit {
            events: chunk.to_vec(),
        };
        match send_ai_sandbox_request(sock_path, &req) {
            Ok(AiSandboxResponse::Ok { audit }) => {
                sent += audit.map_or(chunk.len(), |r| r.accepted);
            }
            Ok(AiSandboxResponse::Error { message }) => {
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    count = chunk.len(),
                    error = %message,
                    "penguin-ai-sandbox rejected audit batch"
                );
            }
            Ok(other) => {
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    response = ?other,
                    "unexpected response from penguin-ai-sandbox RecordAudit"
                );
            }
            Err(err) => {
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    count = chunk.len(),
                    error = %err,
                    "failed forwarding audit batch to penguin-ai-sandbox"
                );
                break;
            }
        }
    }
    sent
}

/// Converts a local `proxy::AuditEvent` into `penguin-ai-sandbox`'s validated wire format.
///
/// Drops events with `target_port == 0` because `penguin-ai-sandbox` requires `1..=65535`.
pub fn convert_proxy_audit_event(
    ev: ProxyAuditEvent,
    fallback_sandbox_id: &str,
) -> Option<AiSandboxAuditEvent> {
    if ev.target_port == 0 {
        return None;
    }
    let sandbox_id = if ev.sandbox_id.is_empty() {
        fallback_sandbox_id.to_string()
    } else {
        ev.sandbox_id
    };
    let host = if ev.target_host.is_empty() {
        None
    } else {
        Some(truncate_safe_text(&ev.target_host, MAX_EVENT_HOST))
    };
    let reason = if ev.reason.is_empty() {
        None
    } else {
        Some(truncate_safe_text(&ev.reason, MAX_EVENT_REASON))
    };
    let binary_path = ev
        .binary_path
        .map(|s| truncate_safe_text(&s, MAX_EVENT_BINARY))
        .filter(|s| !s.is_empty());
    let matched_rule = ev
        .matched_rule
        .map(|s| truncate_safe_text(&s, MAX_EVENT_RULE))
        .filter(|s| !s.is_empty());

    let event_id = match new_uuid_v4() {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(error = %err, "dropping audit event: failed generating UUID v4");
            return None;
        }
    };
    Some(AiSandboxAuditEvent {
        event_id,
        occurred_at: format_unix_secs_rfc3339(ev.ts_secs),
        sandbox_id,
        host,
        port: ev.target_port,
        allowed: ev.allowed,
        reason,
        binary_path,
        matched_rule,
    })
}

/// Strips ASCII control characters and truncates `text` to at most `max_bytes` on a UTF-8 boundary.
fn truncate_safe_text(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for ch in text.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out
}

/// Generates a canonical lowercase RFC 4122 UUID v4 using CSPRNG entropy.
pub fn new_uuid_v4() -> Result<String, String> {
    let src = random_bytes_32().map_err(|e| format!("OS CSPRNG unavailable for UUID v4: {e}"))?;
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&src[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

/// Formats the current system time as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_rfc3339(secs)
}

/// Formats Unix epoch seconds as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_unix_secs_rfc3339_and_uuid() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_798_761_600),
            "2027-01-01T00:00:00Z"
        );
        let id = new_uuid_v4().expect("uuid v4");
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
        assert!(id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        }));
    }

    #[test]
    fn test_convert_proxy_audit_event_drops_zero_port_and_truncates() {
        let zero = ProxyAuditEvent {
            ts_secs: 100,
            sandbox_id: "gs-1".to_string(),
            target_host: String::new(),
            target_port: 0,
            sni: None,
            resolved_ip: None,
            binary_path: None,
            allowed: false,
            matched_rule: None,
            reason: "peer_uid_mismatch".to_string(),
        };
        assert!(convert_proxy_audit_event(zero, "gs-1").is_none());

        let ev = ProxyAuditEvent {
            ts_secs: 1_798_761_600,
            sandbox_id: String::new(),
            target_host: "api.example.com".to_string(),
            target_port: 443,
            sni: Some("api.example.com".to_string()),
            resolved_ip: Some("93.184.216.34".to_string()),
            binary_path: Some("/usr/bin/curl\n".to_string()),
            allowed: true,
            matched_rule: Some("r".repeat(400)),
            reason: "allowed".to_string(),
        };
        let wire = convert_proxy_audit_event(ev, "gs-fallback").expect("valid event");
        assert_eq!(wire.sandbox_id, "gs-fallback");
        assert_eq!(wire.occurred_at, "2027-01-01T00:00:00Z");
        assert_eq!(wire.host.as_deref(), Some("api.example.com"));
        assert_eq!(wire.port, 443);
        assert!(wire.allowed);
        assert_eq!(wire.binary_path.as_deref(), Some("/usr/bin/curl "));
        assert_eq!(wire.matched_rule.as_ref().map(String::len), Some(300));
    }

    #[test]
    fn test_host_bridges_policy_watch_stop_signal_audit_drain_and_shutdown() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "gshell-hb-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("ai.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ai sock");
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_bg = Arc::clone(&server_stop);
        let send_stop = Arc::new(AtomicBool::new(false));
        let send_stop_bg = Arc::clone(&send_stop);
        let audit_received: Arc<Mutex<Vec<AiSandboxAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let audit_received_bg = Arc::clone(&audit_received);
        let stopped_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stopped_ids_bg = Arc::clone(&stopped_ids);
        let poll_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let poll_count_bg = Arc::clone(&poll_count);

        let srv = thread::spawn(move || {
            for incoming in listener.incoming() {
                if server_stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut writer = stream;
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: AiSandboxRequest = serde_json::from_str(&line).expect("decode req");
                let resp = match req {
                    AiSandboxRequest::GetPolicy => {
                        poll_count_bg.fetch_add(1, Ordering::SeqCst);
                        let stop_sandbox_ids = if send_stop_bg.load(Ordering::SeqCst) {
                            vec!["gs-hb-1".to_string()]
                        } else {
                            Vec::new()
                        };
                        AiSandboxResponse::Policy {
                            snapshot: Box::new(AiSandboxPolicySnapshot {
                                policy: Default::default(),
                                etag: Some(if send_stop_bg.load(Ordering::SeqCst) {
                                    "2".repeat(64)
                                } else {
                                    "1".repeat(64)
                                }),
                                managed: false,
                                allow_new_sandboxes: true,
                                deny_reason: None,
                                stop_sandbox_ids,
                                flags: Default::default(),
                                runtime_path: None,
                                daemon_version: "0.2.0".to_string(),
                                daemon_pid: 42,
                            }),
                        }
                    }
                    AiSandboxRequest::RecordAudit { events } => {
                        let accepted = events.len();
                        audit_received_bg.lock().expect("lock").extend(events);
                        AiSandboxResponse::Ok {
                            audit: Some(penguin_sandbox_core::ai_sandbox_ipc::AuditReceipt {
                                accepted,
                                refused: 0,
                                refused_positions: Vec::new(),
                            }),
                        }
                    }
                    AiSandboxRequest::UpdateSandboxState { sandbox_id, state } => {
                        if state == "stopped" {
                            stopped_ids_bg.lock().expect("lock").push(sandbox_id);
                        }
                        AiSandboxResponse::Ok { audit: None }
                    }
                    other => AiSandboxResponse::Error {
                        message: format!("unexpected test op: {other:?}"),
                    },
                };
                let mut out = serde_json::to_vec(&resp).expect("encode resp");
                out.push(b'\n');
                let _ = writer.write_all(&out);
            }
        });

        let stop_requested = Arc::new(AtomicBool::new(false));
        let initial_snapshot = AiSandboxPolicySnapshot {
            policy: Default::default(),
            etag: Some("1".repeat(64)),
            managed: false,
            allow_new_sandboxes: true,
            deny_reason: None,
            stop_sandbox_ids: Vec::new(),
            flags: penguin_sandbox_core::ai_sandbox_ipc::AiSandboxResolvedFlags {
                mcp_gateway: false,
                git_sign: false,
                kube_proxy: false,
                git_cred: false,
                orca_bot_bridge: false,
                ..Default::default()
            },
            runtime_path: None,
            daemon_version: "0.2.0".to_string(),
            daemon_pid: 42,
        };
        let mut bridges = HostBridges::start(HostBridgesConfig {
            sandbox_id: "gs-hb-1".to_string(),
            hmac_secret: "a".repeat(64),
            require_hmac: true,
            listen_tcp: None,
            socket_dir: dir.join("sbx"),
            state_dir: dir.join("state"),
            base_policy: PolicyManifest::default(),
            initial_snapshot,
            ai_sandbox_sock: sock_path.clone(),
            upstream_proxy_addr: "127.0.0.1:9".to_string(),
            upstream_proxy_token: "tok".to_string(),
            orca_bot: None,
            stop_requested: Arc::clone(&stop_requested),
            poll_interval: Duration::from_millis(60),
        })
        .expect("start HostBridges");
        assert!(bridges.endpoints().egress_uds.is_some());

        // Seed an audit event and trigger stop_sandbox_ids on the next poll.
        bridges
            .shared_audit
            .lock()
            .expect("lock")
            .push(ProxyAuditEvent {
                ts_secs: 1_798_761_600,
                sandbox_id: "gs-hb-1".to_string(),
                target_host: "example.com".to_string(),
                target_port: 443,
                sni: Some("example.com".to_string()),
                resolved_ip: Some("93.184.216.34".to_string()),
                binary_path: Some("/usr/bin/curl".to_string()),
                allowed: true,
                matched_rule: Some("default".to_string()),
                reason: "allowed".to_string(),
            });
        send_stop.store(true, Ordering::SeqCst);

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !stop_requested.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            stop_requested.load(Ordering::SeqCst),
            "stop_requested must be set"
        );
        assert!(poll_count.load(Ordering::SeqCst) >= 1);

        bridges.shutdown();
        server_stop.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&sock_path);
        let _ = srv.join();

        assert_eq!(audit_received.lock().expect("lock").len(), 1);
        assert_eq!(
            stopped_ids.lock().expect("lock").as_slice(),
            &["gs-hb-1".to_string()]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
