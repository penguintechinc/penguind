//! Sandbox orchestration, git worktree mounting, and runtime execution for `gshell run`.
//!
//! Handles `gshelld` auto-spawning, standalone in-process proxy mode, git worktree
//! detection, plan compilation, `--dry-run` output, and guaranteed cleanup.

use crate::cli::{
    RunOptions, expand_tilde_path, find_companion_binary, find_executable_on_path,
    parse_agent_dot_spec, resolve_effective_overlays,
};
use penguin_sandbox_core::agent::{AgentKind, GUEST_AGENT_MOUNT_DIR};
use penguin_sandbox_core::ai_sandbox_ipc::{
    AiSandboxPolicySnapshot, AiSandboxRequest, AiSandboxResponse, OrcaMetadata,
    apply_managed_snapshot_to_manifest, default_ai_sandbox_socket_path,
    feature_flags_from_resolved, send_ai_sandbox_request,
};
#[cfg(target_os = "macos")]
use penguin_sandbox_core::compiler::compile_macos_sentrydarwin;
use penguin_sandbox_core::compiler::{HostBindMount, SandboxCompileInput};
#[cfg(target_os = "linux")]
use penguin_sandbox_core::compiler::{
    LINUX_FILE_MASK_NAME, compile_linux_exec_process, compile_linux_runsc,
};
use penguin_sandbox_core::crypto::generate_capability_token;
use penguin_sandbox_core::flags::FeatureFlags;
use penguin_sandbox_core::git_cred::{
    GitCredConfig, GitCredHandle, start_tcp_git_cred_bridge, start_uds_git_cred_bridge,
};
use penguin_sandbox_core::git_sign::{
    GitSignBridgeConfig, GitSignFormat, GitSignHandle, discover_host_git_sign_config,
    start_tcp_git_sign_bridge, start_uds_git_sign_bridge,
};
use penguin_sandbox_core::host_rootfs::{
    EffectiveRootfsMode, HostRootfsPlan, materialize_host_skeleton, plan_host_rootfs,
    resolve_rootfs_mode,
};
use penguin_sandbox_core::ipc::{OrcaLabels, default_runtime_dir, default_state_dir};
use penguin_sandbox_core::kube_proxy::{
    KubeProxyConfig, KubeProxyHandle, find_host_kube_proxy, render_sandbox_kubeconfig_seed,
    render_sandbox_kubeconfig_seed_or_empty, resolve_host_kubeconfig_paths,
    start_tcp_kube_proxy_bridge, start_uds_kube_proxy_bridge, write_kube_seed_atomic,
};
#[cfg(target_os = "linux")]
use penguin_sandbox_core::landlock::{
    PreparedLandlock, enforce_ruleset_fd_pre_exec, prepare_landlock_for_linux_runsc,
};
use penguin_sandbox_core::layering::LayerKind;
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
    GitParentRepoMount, McpServerRule, PolicyManifest, is_normalized_absolute_path,
};
use penguin_sandbox_core::proxy::{
    EgressProxyHandle, ProxySessionConfig, start_tcp_proxy, start_uds_proxy,
};
use penguin_sandbox_core::telemetry::TelemetryHandle;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

/// Holds active host bridges or standalone proxy resources for a running sandbox.
///
/// Ensures `HostBridges` shutdown (plus `UpdateSandboxState { state: "stopped" }`)
/// or standalone proxy shutdown runs even on early exit or error unwinding.
struct ActiveSession {
    sandbox_id: String,
    egress_uds: Option<PathBuf>,
    egress_tcp: Option<SocketAddr>,
    mcp_uds: Option<PathBuf>,
    mcp_tcp: Option<SocketAddr>,
    mcp_gateway_uds: Option<PathBuf>,
    mcp_gateway_tcp: Option<SocketAddr>,
    git_sign_uds: Option<PathBuf>,
    git_sign_tcp: Option<SocketAddr>,
    kube_proxy_uds: Option<PathBuf>,
    kube_proxy_tcp: Option<SocketAddr>,
    kube_seed_dir: Option<PathBuf>,
    orca_bot_rpc_uds: Option<PathBuf>,
    orca_bot_rpc_tcp: Option<SocketAddr>,
    orca_bot_mcp_uds: Option<PathBuf>,
    orca_bot_mcp_tcp: Option<SocketAddr>,
    orca_bot_runtime_id: Option<String>,
    git_cred_uds: Option<PathBuf>,
    git_cred_tcp: Option<SocketAddr>,
    hmac_secret: String,
    host_bridges: Option<crate::host_bridges::HostBridges>,
    stop_requested: Arc<AtomicBool>,
    standalone_proxy: Option<EgressProxyHandle>,
    standalone_mcp_bridge: Option<McpBridgeHandle>,
    standalone_mcp_gateway: Option<McpBridgeHandle>,
    standalone_git_sign: Option<GitSignHandle>,
    standalone_kube_proxy: Option<KubeProxyHandle>,
    standalone_orca_bot_rpc: Option<OrcaBotRpcHandle>,
    standalone_orca_bot_mcp: Option<OrcaBotMcpHandle>,
    standalone_git_cred: Option<GitCredHandle>,
    standalone_dir: Option<PathBuf>,
    deregistered: bool,
}

impl ActiveSession {
    /// Releases `HostBridges` or standalone proxy resources once.
    ///
    /// Safe to invoke explicitly before exit as well as via `Drop`.
    fn cleanup(&mut self) {
        if self.deregistered {
            return;
        }
        self.deregistered = true;
        if let Some(mut bridges) = self.host_bridges.take() {
            bridges.shutdown();
        }
        if let Some(gc) = self.standalone_git_cred.take() {
            gc.shutdown();
        }
        if let Some(mcp) = self.standalone_orca_bot_mcp.take() {
            mcp.shutdown();
        }
        if let Some(rpc) = self.standalone_orca_bot_rpc.take() {
            rpc.shutdown();
        }
        if let Some(kp) = self.standalone_kube_proxy.take() {
            kp.shutdown();
        }
        if let Some(gs) = self.standalone_git_sign.take() {
            gs.shutdown();
        }
        if let Some(gw) = self.standalone_mcp_gateway.take() {
            gw.shutdown();
        }
        if let Some(mcp) = self.standalone_mcp_bridge.take() {
            mcp.shutdown();
        }
        if let Some(proxy) = self.standalone_proxy.take() {
            proxy.shutdown();
        }
        if let Some(dir) = self.standalone_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl Drop for ActiveSession {
    /// Ensures proxy resources are cleaned up if an error path unwinds early.
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Converts local [`OrcaLabels`] into `penguin-ai-sandbox`'s [`OrcaMetadata`] wire type.
fn orca_labels_to_metadata(labels: OrcaLabels) -> OrcaMetadata {
    OrcaMetadata {
        pane_key: labels.pane_key,
        workspace_id: labels.workspace_id,
        worktree_id: labels.worktree_id,
        tab_id: labels.tab_id,
    }
}

/// Fetches the current policy snapshot from `penguin-ai-sandbox`, failing loudly if unusable.
fn fetch_ai_sandbox_policy(sock_path: &Path) -> Result<AiSandboxPolicySnapshot, String> {
    match send_ai_sandbox_request(sock_path, &AiSandboxRequest::GetPolicy)? {
        AiSandboxResponse::Policy { snapshot } => {
            if !snapshot.allow_new_sandboxes {
                let reason = snapshot
                    .deny_reason
                    .clone()
                    .unwrap_or_else(|| "new sandboxes refused by penguin-ai-sandbox".to_string());
                return Err(format!("penguin-ai-sandbox denied new sandbox: {reason}"));
            }
            Ok(*snapshot)
        }
        AiSandboxResponse::Error { message } => Err(format!(
            "penguin-ai-sandbox rejected GetPolicy request: {message}"
        )),
        other => Err(format!(
            "unexpected response from penguin-ai-sandbox GetPolicy: {other:?}"
        )),
    }
}

/// Resolves the gVisor runtime binary, preferring `snapshot.runtime_path`.
///
/// In managed mode, `snapshot.runtime_path` is mandatory. In unmanaged mode, a
/// local `PATH`/companion binary fallback is allowed when `runtime_path` is absent.
fn resolve_runtime_binary_with_policy(
    runtime_name: &str,
    runtime_path_override: Option<&Path>,
    managed_mode: bool,
) -> Result<PathBuf, String> {
    if let Some(p) = runtime_path_override {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "verified runtime path {} reported by penguin-ai-sandbox does not exist",
            p.display()
        ));
    }
    if managed_mode {
        return Err(format!(
            "managed mode requires a verified {runtime_name} runtime_path from penguin-ai-sandbox, but none is installed"
        ));
    }
    find_runtime_binary(runtime_name).ok_or_else(|| {
        format!(
            "required runtime `{runtime_name}` not found on PATH; install {runtime_name} or configure penguin-ai-sandbox"
        )
    })
}

/// Validates every host bind mount via `AiSandboxRequest::CheckFsAccess` and rewrites
/// each mount's `host_path` to the canonical `resolved_path` returned by the daemon.
fn check_host_mounts_via_daemon(
    sock_path: &Path,
    binds: &mut [HostBindMount],
    host_home_dir: Option<&Path>,
    managed_mode: bool,
) -> Result<(), String> {
    let protect_home_hint = |p: &Path| -> &'static str {
        if host_home_dir.is_some_and(|h| p.starts_with(h)) {
            " (hint: if penguind runs with ProtectHome=yes, it cannot inspect paths under $HOME; adjust ProtectHome or policy)"
        } else {
            ""
        }
    };
    for bind in binds.iter_mut() {
        let req_path = bind.host_path.to_string_lossy().into_owned();
        let resp = send_ai_sandbox_request(
            sock_path,
            &AiSandboxRequest::CheckFsAccess { path: req_path },
        )?;
        match resp {
            AiSandboxResponse::FsDecision {
                access,
                resolved_path,
            } => {
                if access == "deny" {
                    let hint = protect_home_hint(&bind.host_path);
                    return Err(format!(
                        "host mount {} (guest {}) denied by penguin-ai-sandbox{hint}",
                        bind.host_path.display(),
                        bind.guest_path
                    ));
                }
                if managed_mode && !bind.read_only && access != "read_write" {
                    let hint = protect_home_hint(&bind.host_path);
                    return Err(format!(
                        "read-write host mount {} (guest {}) not permitted by managed policy (access={access}){hint}",
                        bind.host_path.display(),
                        bind.guest_path
                    ));
                }
                if !managed_mode && !bind.read_only && access == "read_only" {
                    return Err(format!(
                        "read-write host mount {} (guest {}) restricted to read_only by penguin-ai-sandbox",
                        bind.host_path.display(),
                        bind.guest_path
                    ));
                }
                if let Some(resolved) = resolved_path {
                    bind.host_path = PathBuf::from(resolved);
                }
            }
            AiSandboxResponse::Error { message } => {
                let hint = protect_home_hint(&bind.host_path);
                return Err(format!(
                    "penguin-ai-sandbox CheckFsAccess failed for {}: {message}{hint}",
                    bind.host_path.display()
                ));
            }
            other => {
                return Err(format!(
                    "unexpected response from penguin-ai-sandbox CheckFsAccess: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

/// Detects git worktree `.git` pointer files and returns extra bind mount and env vars.
///
/// When `workdir/.git` is a regular file containing `gitdir: ...`, resolves the
/// shared git common directory and mounts it at `/workspace/.git-common` (`rw`).
pub fn detect_git_worktree(
    workdir: &Path,
) -> Result<(Option<HostBindMount>, BTreeMap<String, String>), String> {
    let dot_git = workdir.join(".git");
    if !dot_git.is_file() {
        return Ok((None, BTreeMap::new()));
    }
    let content = fs::read_to_string(&dot_git)
        .map_err(|e| format!("failed to read {}: {e}", dot_git.display()))?;
    let Some(raw_gitdir) = content
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))
        .map(str::trim)
    else {
        return Ok((None, BTreeMap::new()));
    };

    let gitdir_path = {
        let p = PathBuf::from(raw_gitdir);
        let joined = if p.is_absolute() { p } else { workdir.join(p) };
        fs::canonicalize(&joined).unwrap_or(joined)
    };

    let commondir_file = gitdir_path.join("commondir");
    let common_dir = if commondir_file.is_file() {
        let rel = fs::read_to_string(&commondir_file)
            .map_err(|e| format!("failed to read {}: {e}", commondir_file.display()))?;
        let trimmed = rel.trim();
        let candidate = gitdir_path.join(trimmed);
        fs::canonicalize(&candidate).unwrap_or(candidate)
    } else if gitdir_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("worktrees")
    {
        gitdir_path
            .parent()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| gitdir_path.clone())
    } else {
        gitdir_path.clone()
    };

    let mut env_vars = BTreeMap::new();
    let guest_git_dir = if let Ok(rel) = gitdir_path.strip_prefix(&common_dir) {
        if rel.as_os_str().is_empty() {
            "/workspace/.git-common".to_string()
        } else {
            format!("/workspace/.git-common/{}", rel.display())
        }
    } else {
        "/workspace/.git-common".to_string()
    };
    env_vars.insert("GIT_DIR".to_string(), guest_git_dir);
    env_vars.insert("GIT_WORK_TREE".to_string(), "/workspace".to_string());

    let mount = HostBindMount {
        host_path: common_dir,
        guest_path: "/workspace/.git-common".to_string(),
        read_only: false,
    };
    Ok((Some(mount), env_vars))
}

/// Resolved enclosing git repository or worktree root for `/workspace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedWorkspace {
    /// Host directory mounted at `/workspace`.
    pub workspace_host_root: PathBuf,
    /// Guest initial working directory (`/workspace` or `/workspace/<rel>`).
    pub workdir_guest: String,
    /// Additional binds needed for git worktree common directories.
    pub extra_binds: Vec<HostBindMount>,
    /// Extra git environment variables (`GIT_DIR`, `GIT_WORK_TREE`).
    pub extra_env: BTreeMap<String, String>,
    /// Auto-masked git hooks paths inside the workspace.
    pub extra_deny_paths: Vec<String>,
    /// Parent non-bare repository root when `workspace_host_root` is a git worktree.
    pub parent_repo_host_root: Option<PathBuf>,
    /// Shared `.git` directory of `parent_repo_host_root`, if distinct from the worktree.
    pub parent_repo_common_git: Option<PathBuf>,
}

/// Protects a git `hooks` directory without blocking existing hooks from running.
///
/// Real directories are bind-mounted read-only so hooks can execute while tampering
/// fails with `EROFS`; missing or symlinked paths fall back to `extra_deny_paths`.
fn protect_hooks_dir(
    hooks_dir: &Path,
    guest_hooks_path: &str,
    extra_binds: &mut Vec<HostBindMount>,
    extra_deny_paths: &mut Vec<String>,
) {
    match fs::symlink_metadata(hooks_dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            let host_path = fs::canonicalize(hooks_dir).unwrap_or_else(|_| hooks_dir.to_path_buf());
            extra_binds.push(HostBindMount {
                host_path,
                guest_path: guest_hooks_path.to_string(),
                read_only: true,
            });
        }
        _ => {
            extra_deny_paths.push(guest_hooks_path.to_string());
        }
    }
}

/// Walks upward from `workdir` to locate an enclosing `.git` directory or worktree file.
///
/// Stops before `/` and `host_home` so launching from a subdirectory mounts the
/// enclosing repository without ever exposing the raw host home directory.
pub(crate) fn resolve_workspace_git(
    workdir: &Path,
    host_home: Option<&Path>,
    protect_git_hooks: bool,
) -> Result<ResolvedWorkspace, String> {
    let canon_workdir = fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
    let canon_home = host_home.map(|h| fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));

    let mut cur = canon_workdir.clone();
    loop {
        if cur.parent().is_none() {
            break;
        }
        if let Some(ref home) = canon_home
            && &cur == home
        {
            break;
        }
        let dot_git = cur.join(".git");
        if dot_git.is_dir() {
            let workdir_guest = match canon_workdir.strip_prefix(&cur) {
                Ok(rel) if !rel.as_os_str().is_empty() => format!("/workspace/{}", rel.display()),
                _ => "/workspace".to_string(),
            };
            let mut extra_binds = Vec::new();
            let mut extra_deny_paths = Vec::new();
            if protect_git_hooks {
                protect_hooks_dir(
                    &dot_git.join("hooks"),
                    "/workspace/.git/hooks",
                    &mut extra_binds,
                    &mut extra_deny_paths,
                );
            }
            return Ok(ResolvedWorkspace {
                workspace_host_root: cur,
                workdir_guest,
                extra_binds,
                extra_env: BTreeMap::new(),
                extra_deny_paths,
                parent_repo_host_root: None,
                parent_repo_common_git: None,
            });
        }
        if dot_git.is_file() {
            let (wt_mount, wt_env) = detect_git_worktree(&cur)?;
            if let Some(m) = wt_mount {
                let workdir_guest = match canon_workdir.strip_prefix(&cur) {
                    Ok(rel) if !rel.as_os_str().is_empty() => {
                        format!("/workspace/{}", rel.display())
                    }
                    _ => "/workspace".to_string(),
                };
                let (parent_repo_host_root, parent_repo_common_git) =
                    if m.host_path.file_name().and_then(|n| n.to_str()) == Some(".git") {
                        match m.host_path.parent().filter(|p| p.is_dir()) {
                            Some(parent) => {
                                let canon_parent = fs::canonicalize(parent)
                                    .unwrap_or_else(|_| parent.to_path_buf());
                                if canon_parent != cur {
                                    (Some(canon_parent), Some(m.host_path.clone()))
                                } else {
                                    (None, None)
                                }
                            }
                            None => (None, None),
                        }
                    } else {
                        (None, None)
                    };
                let hooks_host = m.host_path.join("hooks");
                let mut extra_binds = vec![m];
                let mut extra_deny_paths = Vec::new();
                if protect_git_hooks {
                    protect_hooks_dir(
                        &hooks_host,
                        "/workspace/.git-common/hooks",
                        &mut extra_binds,
                        &mut extra_deny_paths,
                    );
                }
                return Ok(ResolvedWorkspace {
                    workspace_host_root: cur,
                    workdir_guest,
                    extra_binds,
                    extra_env: wt_env,
                    extra_deny_paths,
                    parent_repo_host_root,
                    parent_repo_common_git,
                });
            }
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent.to_path_buf(),
            _ => break,
        }
    }

    Ok(ResolvedWorkspace {
        workspace_host_root: workdir.to_path_buf(),
        workdir_guest: "/workspace".to_string(),
        extra_binds: Vec::new(),
        extra_env: BTreeMap::new(),
        extra_deny_paths: Vec::new(),
        parent_repo_host_root: None,
        parent_repo_common_git: None,
    })
}

/// Collects guest deny-mask paths for sensitive files/directories inside a mounted parent git repo.
///
/// Uses a bounded non-symlink DFS (`max_depth = 3`, `max_entries = 2000`) and skips the
/// active worktree root when it resides inside `parent_root`.
fn collect_parent_repo_secret_masks(
    parent_root: &Path,
    parent_guest: &str,
    active_ws_root: &Path,
) -> Vec<String> {
    const MAX_DEPTH: usize = 3;
    const MAX_ENTRIES: usize = 2000;
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
        ".ruff_cache",
    ];
    const EXACT_SECRET_FILES: &[&str] = &[
        ".env",
        "credentials.json",
        "service-account.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
    ];
    const ENV_TEMPLATE_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist"];
    const SECRET_EXTS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".jks"];

    let mut masks = BTreeSet::new();
    for fixed in [".env", ".env.local", "credentials.json", "secrets"] {
        masks.insert(format!("{parent_guest}/{fixed}"));
    }

    let canon_active =
        fs::canonicalize(active_ws_root).unwrap_or_else(|_| active_ws_root.to_path_buf());
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(parent_root.to_path_buf(), String::new(), 0)];
    let mut visited = 0usize;

    while let Some((dir, rel_prefix, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        entries.sort();
        for entry in entries {
            if visited >= MAX_ENTRIES {
                return masks.into_iter().collect();
            }
            visited += 1;

            let Ok(meta) = fs::symlink_metadata(&entry) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name_str) = entry.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let rel = if rel_prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            let lower = name_str.to_ascii_lowercase();

            if meta.file_type().is_dir() {
                if SKIP_DIRS.contains(&name_str) {
                    continue;
                }
                let canon_entry = fs::canonicalize(&entry).unwrap_or_else(|_| entry.clone());
                if canon_entry == canon_active {
                    continue;
                }
                if lower == "secrets" || lower == ".secrets" {
                    masks.insert(format!("{parent_guest}/{rel}"));
                    continue;
                }
                if depth < MAX_DEPTH {
                    stack.push((entry, rel, depth + 1));
                }
            } else if meta.file_type().is_file() {
                let is_env_variant = lower.starts_with(".env.")
                    && !ENV_TEMPLATE_SUFFIXES.iter().any(|suf| lower.ends_with(suf));
                let is_exact = EXACT_SECRET_FILES.contains(&lower.as_str());
                let is_secret_ext = SECRET_EXTS.iter().any(|ext| lower.ends_with(ext));
                if is_exact || is_env_variant || is_secret_ext {
                    masks.insert(format!("{parent_guest}/{rel}"));
                }
            }
        }
    }

    masks.into_iter().collect()
}

/// Resolved multi-mount bind table, environment additions, and auto-deny paths.
///
/// Built deterministically by [`resolve_sandbox_mounts`] before plan compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMounts {
    /// Merged host bind mounts sorted by guest destination path.
    pub host_binds: Vec<HostBindMount>,
    /// Extra environment variables (git worktree paths, `GSHELL_SANDBOX_DOT`).
    pub extra_env: BTreeMap<String, String>,
    /// Additional masked guest paths (such as `.git/hooks` and `.git-common/hooks`).
    pub extra_deny_paths: Vec<String>,
    /// Initial guest working directory (`/workspace` when mounted, else `/sandbox`).
    pub workdir_guest: String,
}

/// Pre-seeds an unlocked sandbox-local keyring at `<host_dot>/xdg-data/keyrings/`.
///
/// Mirrors OpenShell's headless keyring setup so Secret Service clients persist
/// OAuth logins without GTK prompt failures or host keyring exposure.
pub(crate) fn preseed_agent_keyring(host_dot: &Path) -> Result<(), String> {
    let keyrings_dir = host_dot.join("xdg-data").join("keyrings");
    fs::create_dir_all(&keyrings_dir).map_err(|e| {
        format!(
            "failed to create keyring dir {}: {e}",
            keyrings_dir.display()
        )
    })?;
    let _ = fs::set_permissions(&keyrings_dir, fs::Permissions::from_mode(0o700));
    let login_keyring = keyrings_dir.join("login.keyring");
    if login_keyring.exists() {
        return Ok(());
    }
    let default_file = keyrings_dir.join("default");
    fs::write(&default_file, b"login").map_err(|e| {
        format!(
            "failed to write keyring default {}: {e}",
            default_file.display()
        )
    })?;
    fs::set_permissions(&default_file, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed to chmod keyring default {}: {e}",
            default_file.display()
        )
    })?;
    fs::write(
        &login_keyring,
        b"[keyring]\ndisplay-name=login\nctime=0\nmtime=0\nlock-on-idle=false\nlock-after=false\n",
    )
    .map_err(|e| format!("failed to write {}: {e}", login_keyring.display()))?;
    fs::set_permissions(&login_keyring, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod {}: {e}", login_keyring.display()))?;
    Ok(())
}

/// Returns `true` when an environment variable name looks like a credential or secret.
fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "API_KEY",
        "PASSWORD",
        "CREDENTIAL",
        "PRIVATE_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Builds ephemeral `.claude.json` seed bytes, injecting enabled MCP servers when active.
///
/// Preserves all existing host login state and MCP servers. If an existing host
/// file fails JSON parsing, logs a warning and returns the original bytes untouched.
pub(crate) fn build_claude_seed_json(
    host_claude_json: Option<&Path>,
    safe_fetch_cmd: Option<&str>,
    gateway_cmd: Option<&str>,
    gateway_servers: &[String],
) -> Result<Option<Vec<u8>>, String> {
    let raw_bytes = match host_claude_json {
        Some(path) if fs::metadata(path).map(|m| m.is_file()).unwrap_or(false) => Some(
            fs::read(path)
                .map_err(|e| format!("failed to read host claude seed {}: {e}", path.display()))?,
        ),
        _ => None,
    };

    let inject_gateway = gateway_cmd.is_some() && !gateway_servers.is_empty();
    if safe_fetch_cmd.is_none() && !inject_gateway {
        return Ok(raw_bytes);
    }

    let mut doc: serde_json::Value = match raw_bytes {
        Some(ref bytes) => match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "host .claude.json is not valid JSON; copying unmodified without MCP seed injection"
                );
                return Ok(raw_bytes);
            }
        },
        None => json!({}),
    };

    if let Some(root_obj) = doc.as_object_mut() {
        let servers_entry = root_obj
            .entry("mcpServers".to_string())
            .or_insert_with(|| json!({}));
        if !servers_entry.is_object() {
            tracing::warn!("host .claude.json mcpServers is not a JSON object; leaving unmodified");
            return Ok(raw_bytes);
        }
        if let Some(servers_obj) = servers_entry.as_object_mut() {
            if let Some(cmd) = safe_fetch_cmd {
                servers_obj.insert(
                    "penguintech-safe-fetch".to_string(),
                    json!({
                        "type": "stdio",
                        "command": cmd,
                        "args": ["--mcp-stdio"]
                    }),
                );
            }
            if let Some(cmd) = gateway_cmd {
                for name in gateway_servers {
                    servers_obj.insert(
                        name.clone(),
                        json!({
                            "type": "stdio",
                            "command": cmd,
                            "args": ["--mcp-stdio", "--server", name]
                        }),
                    );
                }
            }
        }
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|e| format!("failed serializing Claude seed JSON: {e}"))?;
        Ok(Some(encoded))
    } else {
        Ok(raw_bytes)
    }
}

/// Redacts secret-looking `KEY=VALUE` entries in compiled OCI JSON for `--dry-run` output.
pub(crate) fn redact_oci_env_for_dry_run(oci: &mut serde_json::Value) {
    let Some(env_arr) = oci
        .get_mut("process")
        .and_then(|p| p.get_mut("env"))
        .and_then(|e| e.as_array_mut())
    else {
        return;
    };
    for entry in env_arr.iter_mut() {
        let Some(raw) = entry.as_str() else {
            continue;
        };
        let Some((key, _)) = raw.split_once('=') else {
            continue;
        };
        if is_secret_env_key(key) {
            *entry = serde_json::Value::String(format!("{key}=[REDACTED]"));
        }
    }
}

/// Resolves workdir, policy mounts, agent dot-dir, and CLI `--mount` overrides.
///
/// Applies precedence `workdir < policy.filesystem_policy.mounts < --agent-dot < --mount`,
/// honors `include_workdir` and `optional`, auto-creates missing `--agent-dot` dirs
/// with `0700` permissions on real runs, and masks git hooks when enabled.
#[cfg(test)]
pub fn resolve_sandbox_mounts(
    policy: &PolicyManifest,
    opts: &RunOptions,
    workdir: &Path,
) -> Result<ResolvedMounts, String> {
    let host_home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_sandbox_mounts_with_home(
        policy,
        opts,
        workdir,
        EffectiveRootfsMode::Image,
        host_home.as_deref(),
    )
}

/// Returns `true` when `guest` equals any entry in `denies` or lies beneath it.
fn path_is_denied(guest: &str, denies: &[String]) -> bool {
    denies.iter().any(|deny| {
        guest == deny
            || (deny == "/" && guest.starts_with('/'))
            || guest
                .strip_prefix(deny.as_str())
                .map(|rest| rest.starts_with('/'))
                .unwrap_or(false)
    })
}

/// Returns `true` when `path` equals `prefix` or lies beneath it on a path boundary.
fn path_str_same_or_child(path: &str, prefix: &str) -> bool {
    path == prefix
        || (prefix == "/" && path.starts_with('/'))
        || path
            .strip_prefix(prefix)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

/// Checks whether a canonical workspace root is safe to mirror at its host path.
fn can_mirror_workspace_root(
    workspace_root: &Path,
    host_home: Option<&Path>,
    policy_denies: &[String],
    existing_ro_binds: &[HostBindMount],
) -> bool {
    let Some(raw) = workspace_root.to_str() else {
        return false;
    };
    if !is_normalized_absolute_path(raw) || raw == "/" {
        return false;
    }
    const RESERVED_PREFIXES: &[&str] = &[
        "/workspace",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/lib32",
        "/libx32",
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/sandbox",
        "/root",
        "/opt",
    ];
    if RESERVED_PREFIXES
        .iter()
        .any(|p| path_str_same_or_child(raw, p) || path_str_same_or_child(p, raw))
    {
        return false;
    }
    const TOP_LEVEL_CONTAINER_DIRS: &[&str] = &["/tmp", "/var", "/var/tmp", "/home", "/mnt"];
    if TOP_LEVEL_CONTAINER_DIRS.contains(&raw) {
        return false;
    }
    if let Some(home) = host_home {
        let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        if workspace_root == home || workspace_root == canon_home {
            return false;
        }
    }
    if path_is_denied(raw, policy_denies) {
        return false;
    }
    if existing_ro_binds.iter().any(|b| {
        path_str_same_or_child(raw, &b.guest_path) || path_str_same_or_child(&b.guest_path, raw)
    }) {
        return false;
    }
    true
}

/// Resolves mounts with an explicit optional `host_home` (safe for parallel unit tests).
#[cfg(test)]
pub(crate) fn resolve_sandbox_mounts_with_home(
    policy: &PolicyManifest,
    opts: &RunOptions,
    workdir: &Path,
    mode: EffectiveRootfsMode,
    host_home: Option<&Path>,
) -> Result<ResolvedMounts, String> {
    resolve_sandbox_mounts_full(policy, opts, workdir, mode, host_home, &[], true)
}

/// Resolves mounts with explicit `host_home`, pre-planned read-only host binds, and
/// parent-repo kill-switch flag.
///
/// Auto-mounts existing `<host_home>/.agents` read-only at `/root/.agents`,
/// `/sandbox/.agents`, and `<host_home>/.agents` (unless denied or overridden).
/// When `opts.mirror_workdir` is true and safe, also mirrors `/workspace` at the
/// workspace root's canonical host path so IDE launchers and agents see identical paths.
pub(crate) fn resolve_sandbox_mounts_full(
    policy: &PolicyManifest,
    opts: &RunOptions,
    workdir: &Path,
    mode: EffectiveRootfsMode,
    host_home: Option<&Path>,
    host_ro_binds: &[HostBindMount],
    git_parent_enabled: bool,
) -> Result<ResolvedMounts, String> {
    let mut bind_map: BTreeMap<String, HostBindMount> = BTreeMap::new();
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
    let mut extra_deny_paths: Vec<String> = Vec::new();
    let mut effective_agent_dot = opts.agent_dot.clone();
    let mut workdir_guest_override: Option<String> = None;

    if let Some(ref agent) = opts.agent {
        extra_deny_paths.extend(agent.other_agents_legacy_deny_paths());
        if mode == EffectiveRootfsMode::Image {
            let agent_stage_dir = opts.agents_dir.join(agent.as_str());
            let bundled_in_rootfs = agent.is_bundled_in(&opts.rootfs);
            if opts.dry_run {
                if agent_stage_dir.exists() || !bundled_in_rootfs {
                    let host_path = if agent_stage_dir.exists() {
                        fs::canonicalize(&agent_stage_dir).unwrap_or(agent_stage_dir)
                    } else {
                        agent_stage_dir
                    };
                    bind_map.insert(
                        GUEST_AGENT_MOUNT_DIR.to_string(),
                        HostBindMount {
                            host_path,
                            guest_path: GUEST_AGENT_MOUNT_DIR.to_string(),
                            read_only: true,
                        },
                    );
                }
            } else if agent.is_staged_in(&opts.agents_dir) {
                let host_path = fs::canonicalize(&agent_stage_dir).unwrap_or(agent_stage_dir);
                bind_map.insert(
                    GUEST_AGENT_MOUNT_DIR.to_string(),
                    HostBindMount {
                        host_path,
                        guest_path: GUEST_AGENT_MOUNT_DIR.to_string(),
                        read_only: true,
                    },
                );
            } else if bundled_in_rootfs {
                tracing::debug!(
                    agent = agent.as_str(),
                    rootfs = %opts.rootfs.display(),
                    "using bundled agent binary inside singular rootfs"
                );
            } else {
                return Err(format!(
                    "agent '{}' is not installed in rootfs ({}) or staged at {}; run 'gshell rootfs build' or 'scripts/setup-gshell.sh'",
                    agent.as_str(),
                    opts.rootfs
                        .join("usr/local/bin")
                        .join(agent.binary_name())
                        .display(),
                    agent_stage_dir.display()
                ));
            }
        }
        if effective_agent_dot.is_none() {
            effective_agent_dot = Some(parse_agent_dot_spec(&agent.default_dot_rel())?);
        }
    }

    if policy.filesystem_policy.include_workdir {
        let ws = resolve_workspace_git(
            workdir,
            host_home,
            policy.filesystem_policy.protect_git_hooks,
        )?;
        let ws_host_root = ws.workspace_host_root.clone();
        let ws_host_root_canon =
            fs::canonicalize(&ws_host_root).unwrap_or_else(|_| ws_host_root.clone());
        let parent_repo_host_root = ws.parent_repo_host_root.clone();
        let parent_repo_common_git = ws.parent_repo_common_git.clone();
        bind_map.insert(
            "/workspace".to_string(),
            HostBindMount {
                host_path: ws.workspace_host_root,
                guest_path: "/workspace".to_string(),
                read_only: false,
            },
        );
        for m in ws.extra_binds {
            bind_map.insert(m.guest_path.clone(), m);
        }
        let mut ws_extra_env = ws.extra_env;
        let mut ws_extra_deny = ws.extra_deny_paths;
        let mut ws_workdir_guest = ws.workdir_guest;
        let effective_parent_mode = if !git_parent_enabled {
            GitParentRepoMount::None
        } else {
            opts.git_parent_repo
                .unwrap_or(policy.filesystem_policy.git_parent_repo_mount)
        };
        if effective_parent_mode != GitParentRepoMount::None
            && let (Some(parent_root), Some(common_git)) =
                (parent_repo_host_root, parent_repo_common_git)
            && parent_root.is_dir()
            && can_mirror_workspace_root(
                &parent_root,
                host_home,
                &policy.filesystem_policy.deny,
                host_ro_binds,
            )
            && !penguin_sandbox_core::host_rootfs::is_forbidden_host_secret_path(
                &parent_root,
                host_home,
            )
        {
            let parent_guest = parent_root.to_string_lossy().into_owned();
            if !bind_map.contains_key(&parent_guest) {
                bind_map.insert(
                    parent_guest.clone(),
                    HostBindMount {
                        host_path: parent_root.clone(),
                        guest_path: parent_guest.clone(),
                        read_only: effective_parent_mode == GitParentRepoMount::ReadOnly,
                    },
                );
                if policy.filesystem_policy.protect_git_hooks {
                    let mut parent_hook_binds = Vec::new();
                    protect_hooks_dir(
                        &common_git.join("hooks"),
                        &format!("{parent_guest}/.git/hooks"),
                        &mut parent_hook_binds,
                        &mut ws_extra_deny,
                    );
                    for hb in parent_hook_binds {
                        bind_map.insert(hb.guest_path.clone(), hb);
                    }
                }
                ws_extra_deny.extend(collect_parent_repo_secret_masks(
                    &parent_root,
                    &parent_guest,
                    &ws_host_root_canon,
                ));
            }
        }
        if opts.mirror_workdir
            && can_mirror_workspace_root(
                &ws_host_root,
                host_home,
                &policy.filesystem_policy.deny,
                host_ro_binds,
            )
        {
            let mirror_root = ws_host_root.to_string_lossy().into_owned();
            bind_map.insert(
                mirror_root.clone(),
                HostBindMount {
                    host_path: ws_host_root,
                    guest_path: mirror_root.clone(),
                    read_only: false,
                },
            );
            ws_workdir_guest = if let Some(rel) = ws_workdir_guest.strip_prefix("/workspace/") {
                format!("{mirror_root}/{rel}")
            } else {
                mirror_root.clone()
            };
            if ws_extra_env.get("GIT_WORK_TREE").map(String::as_str) == Some("/workspace") {
                ws_extra_env.insert("GIT_WORK_TREE".to_string(), mirror_root.clone());
            }
            if policy.filesystem_policy.protect_git_hooks {
                if let Some(hooks_bind) = bind_map.get("/workspace/.git/hooks").cloned() {
                    let mirror_hooks = format!("{mirror_root}/.git/hooks");
                    bind_map.insert(
                        mirror_hooks.clone(),
                        HostBindMount {
                            host_path: hooks_bind.host_path,
                            guest_path: mirror_hooks,
                            read_only: true,
                        },
                    );
                } else if ws_extra_deny.iter().any(|p| p == "/workspace/.git/hooks") {
                    ws_extra_deny.push(format!("{mirror_root}/.git/hooks"));
                }
            }
        }
        extra_env.extend(ws_extra_env);
        extra_deny_paths.extend(ws_extra_deny);
        workdir_guest_override = Some(ws_workdir_guest);
    }

    for pm in &policy.filesystem_policy.mounts {
        let raw_host = expand_tilde_path(&pm.host)?;
        if !opts.dry_run && !raw_host.exists() {
            if pm.optional {
                tracing::warn!(
                    host = %raw_host.display(),
                    guest = %pm.guest,
                    "skipping missing optional policy mount"
                );
                continue;
            }
            return Err(format!(
                "required policy mount host path does not exist: {}",
                raw_host.display()
            ));
        }
        let host_path = if raw_host.exists() {
            fs::canonicalize(&raw_host).unwrap_or(raw_host)
        } else {
            raw_host
        };
        bind_map.insert(
            pm.guest.clone(),
            HostBindMount {
                host_path,
                guest_path: pm.guest.clone(),
                read_only: pm.read_only,
            },
        );
    }

    let agent_spec_opt = opts.agent.as_ref().map(AgentKind::resolve_spec);
    if let Some((host_dot, guest_dot)) = &effective_agent_dot {
        if !opts.dry_run && !host_dot.exists() {
            fs::create_dir_all(host_dot).map_err(|e| {
                format!(
                    "failed to create --agent-dot directory {}: {e}",
                    host_dot.display()
                )
            })?;
            let _ = fs::set_permissions(host_dot, fs::Permissions::from_mode(0o700));
        }
        let resolved_dot = if host_dot.exists() {
            fs::canonicalize(host_dot).unwrap_or_else(|_| host_dot.clone())
        } else {
            host_dot.clone()
        };
        let enable_keyring = agent_spec_opt
            .as_ref()
            .map(|s| s.enable_keyring)
            .unwrap_or(false);
        if !opts.dry_run
            && enable_keyring
            && let Err(err) = preseed_agent_keyring(host_dot)
        {
            tracing::warn!(
                dot = %host_dot.display(),
                error = %err,
                "skipping sandbox keyring pre-seed"
            );
        }
        bind_map.insert(
            guest_dot.clone(),
            HostBindMount {
                host_path: resolved_dot.clone(),
                guest_path: guest_dot.clone(),
                read_only: false,
            },
        );
        if agent_spec_opt
            .as_ref()
            .map(|s| s.mirror_host_dot)
            .unwrap_or(false)
        {
            let mirror = host_dot.to_string_lossy().into_owned();
            if is_normalized_absolute_path(&mirror)
                && mirror != *guest_dot
                && (mode == EffectiveRootfsMode::Host || !policy.filesystem_policy.read_only_root)
                && !path_is_denied(&mirror, &policy.filesystem_policy.deny)
            {
                bind_map.entry(mirror.clone()).or_insert(HostBindMount {
                    host_path: resolved_dot,
                    guest_path: mirror,
                    read_only: false,
                });
            }
        }
        extra_env.insert("GSHELL_SANDBOX_DOT".to_string(), guest_dot.clone());
    }

    if let Some(ref spec) = agent_spec_opt
        && !spec.extra_data_dirs.is_empty()
        && let Some(home) = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    {
        for rel in &spec.extra_data_dirs {
            let host_data = home.join(rel);
            if !opts.dry_run && !host_data.exists() {
                if let Err(err) = fs::create_dir_all(&host_data) {
                    tracing::warn!(
                        path = %host_data.display(),
                        error = %err,
                        "failed to create harness data dir"
                    );
                } else {
                    let _ = fs::set_permissions(&host_data, fs::Permissions::from_mode(0o700));
                }
            }
            let resolved_data = if host_data.exists() {
                fs::canonicalize(&host_data).unwrap_or(host_data)
            } else {
                host_data
            };
            let guest_dest = format!("/root/{rel}");
            bind_map.entry(guest_dest.clone()).or_insert(HostBindMount {
                host_path: resolved_data,
                guest_path: guest_dest,
                read_only: false,
            });
        }
    }

    if opts.agent.is_some()
        && let Some(home) = host_home
    {
        let agents_dir = home.join(".agents");
        if agents_dir.is_dir() {
            let resolved_agents =
                fs::canonicalize(&agents_dir).unwrap_or_else(|_| agents_dir.clone());
            let mut targets = vec!["/root/.agents".to_string(), "/sandbox/.agents".to_string()];
            let mirror = agents_dir.to_string_lossy().into_owned();
            if is_normalized_absolute_path(&mirror)
                && (mode == EffectiveRootfsMode::Host || !policy.filesystem_policy.read_only_root)
                && !targets.contains(&mirror)
            {
                targets.push(mirror);
            }
            for dest in targets {
                if !path_is_denied(&dest, &policy.filesystem_policy.deny) {
                    bind_map.entry(dest.clone()).or_insert(HostBindMount {
                        host_path: resolved_agents.clone(),
                        guest_path: dest,
                        read_only: true,
                    });
                }
            }
        }
    }

    for m in &opts.mounts {
        if !opts.dry_run && !m.host_path.exists() {
            return Err(format!(
                "--mount host path does not exist: {}",
                m.host_path.display()
            ));
        }
        let resolved_host = if m.host_path.exists() {
            fs::canonicalize(&m.host_path).unwrap_or_else(|_| m.host_path.clone())
        } else {
            m.host_path.clone()
        };
        bind_map.insert(
            m.guest_path.clone(),
            HostBindMount {
                host_path: resolved_host,
                guest_path: m.guest_path.clone(),
                read_only: m.read_only,
            },
        );
    }

    let workdir_guest = if bind_map.contains_key("/workspace") {
        workdir_guest_override.unwrap_or_else(|| "/workspace".to_string())
    } else {
        "/sandbox".to_string()
    };

    Ok(ResolvedMounts {
        host_binds: bind_map.into_values().collect(),
        extra_env,
        extra_deny_paths,
        workdir_guest,
    })
}

/// Resolves the host runtime binary (`runsc` or `sentrydarwin`) path when installed.
fn find_runtime_binary(name: &str) -> Option<PathBuf> {
    let companion = find_companion_binary(name);
    if companion.is_file() {
        Some(companion)
    } else {
        find_executable_on_path(name)
    }
}

/// Whether policy, pass-through, or the CLI already defines `RUSTUP_HOME` for the guest.
/// A pass-through entry only counts when the host process has the variable set, because
/// `build_sanitized_env` copies it only in that case.
fn rustup_home_already_set(
    env_set: bool,
    pass_through_listed: bool,
    host_has_var: bool,
    extra_env: bool,
) -> bool {
    env_set || (pass_through_listed && host_has_var) || extra_env
}

/// Guest `RUSTUP_HOME` default for host-proxied mode: the bound host `~/.rustup`, unless
/// `RUSTUP_HOME` is already set elsewhere. `CARGO_HOME` is never touched here.
fn rustup_home_default(host_bound: Option<&str>, already_set: bool) -> Option<String> {
    if already_set {
        return None;
    }
    host_bound.map(str::to_string)
}

/// Collects all unique binary basenames referenced in `policy` allowlists.
fn collect_policy_binary_names(policy: &PolicyManifest) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for rule in policy.network_policies.values() {
        for b in &rule.binaries {
            if let Some(name) = Path::new(&b.path).file_name().and_then(|n| n.to_str())
                && !name.is_empty()
            {
                names.insert(name.to_string());
            }
        }
    }
    for rule in policy.credentials.values() {
        for b in &rule.binaries {
            if let Some(name) = Path::new(&b.path).file_name().and_then(|n| n.to_str())
                && !name.is_empty()
            {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// Resolves the host `gshell-guest` binary path when present.
fn find_guest_shim_binary() -> Option<PathBuf> {
    let companion = find_companion_binary("gshell-guest");
    let found = if companion.is_file() {
        Some(companion)
    } else {
        find_executable_on_path("gshell-guest")
    };
    found.map(|p| fs::canonicalize(&p).unwrap_or(p))
}

/// Computes the 16-hex-char SHA-256 fingerprint of the installed `gshell-guest` binary.
pub fn compute_current_guest_fingerprint() -> Option<String> {
    let bin = find_guest_shim_binary()?;
    let hex = penguin_sandbox_core::crypto::sha256_file(&bin).ok()?;
    Some(hex.chars().take(16).collect())
}

/// Executes `gshell run`, supporting `--standalone`, `--dry-run`, host-proxied
/// zero-overlay Linux `runsc`, unpacked Linux image mode, and macOS `sentrydarwin`.
///
/// Compiles the platform plan, updates `gshelld` PID tracking, records boot
/// latency telemetry, and always cleans up bundle directories and registrations.
pub fn execute_run(opts: RunOptions, telemetry: &TelemetryHandle) -> Result<i32, String> {
    let start_instant = Instant::now();
    let debug_enabled = opts.debug || penguin_sandbox_core::telemetry::env_debug_enabled();
    if debug_enabled {
        telemetry.set_stderr_min_severity(penguin_sandbox_core::telemetry::SEVERITY_DEBUG);
    }
    let workdir = fs::canonicalize(&opts.workdir).unwrap_or_else(|_| opts.workdir.clone());
    let effective_overlays = resolve_effective_overlays(
        &opts.policy_path,
        LayerKind::Policy,
        &opts.policy_overlays,
        opts.no_overlays,
    )?;
    let policy = PolicyManifest::load_with_overlays(&opts.policy_path, &effective_overlays)
        .map_err(|e| format!("failed to load policy {}: {e}", opts.policy_path.display()))?;
    if let Err(errs) = policy.validate() {
        return Err(format!(
            "policy validation failed for {}: {}",
            opts.policy_path.display(),
            errs.join("; ")
        ));
    }
    let base_policy = match opts.agent.clone() {
        Some(a) => policy.scoped_for_agent(a),
        None => policy,
    };

    let socket_path = default_ai_sandbox_socket_path();
    let policy_snapshot_opt = if !opts.dry_run && !opts.standalone {
        Some(fetch_ai_sandbox_policy(&socket_path)?)
    } else {
        None
    };
    let (mut effective_policy, flags, runtime_path_override, managed_mode) =
        if let Some(ref snapshot) = policy_snapshot_opt {
            let clamped = apply_managed_snapshot_to_manifest(&base_policy, snapshot)?;
            let resolved_flags = feature_flags_from_resolved(&snapshot.flags);
            let runtime_override = snapshot.runtime_path.as_deref().map(PathBuf::from);
            (clamped, resolved_flags, runtime_override, snapshot.managed)
        } else {
            (base_policy.clone(), FeatureFlags::load(), None, false)
        };
    #[allow(unused_mut)]
    let mut effective_persist: Option<String> = None;
    if let Some(ref raw_key) = opts.persist {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = raw_key;
            return Err(
                "gshell run --persist is only supported on Linux (runsc); macOS sentrydarwin uses per-run sandboxes with persistent disk mounts"
                    .to_string(),
            );
        }
        #[cfg(target_os = "linux")]
        {
            if !flags.persistent_sessions_enabled() {
                tracing::warn!(
                    session_key = %raw_key,
                    "persistent sessions disabled via gshell.disable-persistent-sessions; running ephemeral sandbox"
                );
            } else {
                effective_persist = Some(raw_key.clone());
            }
        }
    }

    #[cfg(target_os = "linux")]
    let mut persist_lock: Option<crate::session::SessionLock> = None;
    #[cfg(target_os = "linux")]
    let persist_session_dir: Option<PathBuf> = effective_persist
        .as_deref()
        .map(crate::session::session_dir_for);

    #[cfg(target_os = "linux")]
    if let (Some(session_key), Some(sdir)) = (&effective_persist, &persist_session_dir) {
        if !opts.dry_run {
            persist_lock = Some(crate::session::SessionLock::acquire(sdir)?);
        }
        if let Some(mut rec) = crate::session::load_session_record(sdir)? {
            if crate::session::is_session_live(&rec, &socket_path) {
                let req_agent = opts.agent.as_ref().map(|a| a.as_str().to_string());
                if rec.agent != req_agent {
                    return Err(format!(
                        "persistent session '{session_key}' belongs to agent {:?}, not {:?} (stop it with `gshell session stop {session_key}` first)",
                        rec.agent, req_agent
                    ));
                }
                let exec_workdir_guest = crate::session::resolve_exec_workdir(
                    Path::new(&rec.workdir),
                    &rec.workdir_guest,
                    &workdir,
                )?;
                let (terminal, console_size) =
                    if !opts.dry_run && flags.pty_enabled() && crate::tty::is_interactive_tty() {
                        (true, crate::tty::query_winsize(libc::STDIN_FILENO))
                    } else {
                        (false, None)
                    };
                let host_rootfs_mode = resolve_rootfs_mode(
                    &effective_policy.gvisor.rootfs_mode,
                    opts.rootfs_mode.as_deref(),
                    opts.rootfs_explicit,
                    &flags,
                    env::consts::OS,
                )? == EffectiveRootfsMode::Host;
                let guest_shim_exec = if host_rootfs_mode {
                    "/run/gshell/gshell-guest"
                } else {
                    "/usr/local/bin/gshell-guest"
                };
                let exec_proc = compile_linux_exec_process(
                    &effective_policy,
                    &flags,
                    guest_shim_exec,
                    &exec_workdir_guest,
                    &opts.command,
                    &opts.extra_env,
                    opts.agent.as_ref(),
                    host_rootfs_mode,
                    terminal,
                    console_size,
                )?;
                let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
                if opts.dry_run {
                    let mut exec_args = rec.runsc_args.clone();
                    exec_args.push("--root".to_string());
                    exec_args.push(runsc_state.to_string_lossy().into_owned());
                    exec_args.push("exec".to_string());
                    exec_args.push("--process".to_string());
                    exec_args.push("<exec-process.json>".to_string());
                    if terminal {
                        exec_args.push("--console-socket".to_string());
                        exec_args.push("<console.sock>".to_string());
                    }
                    exec_args.push(rec.sandbox_id.clone());
                    let out = json!({
                        "mode": "persist_exec",
                        "session_key": session_key,
                        "sandbox_id": rec.sandbox_id,
                        "workdir_guest": exec_workdir_guest,
                        "exec_args": exec_args,
                        "exec_process_json": exec_proc,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out)
                            .map_err(|e| format!("failed serializing dry-run plan: {e}"))?
                    );
                    return Ok(0);
                }
                rec.last_exec_secs = crate::session::unix_time_secs();
                crate::session::save_session_record(sdir, &rec)?;
                drop(persist_lock.take());
                return run_linux_exec(
                    Path::new(&rec.runsc_bin),
                    &rec.runsc_args,
                    &runsc_state,
                    Path::new(&rec.bundle_dir),
                    &rec.sandbox_id,
                    &exec_proc,
                    terminal,
                    None,
                );
            } else if !opts.dry_run {
                let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
                crate::session::runsc_delete_force(
                    Path::new(&rec.runsc_bin),
                    &rec.runsc_args,
                    &runsc_state,
                    &rec.sandbox_id,
                );
                let _ = send_ai_sandbox_request(
                    &socket_path,
                    &AiSandboxRequest::UpdateSandboxState {
                        sandbox_id: rec.sandbox_id,
                        state: "stopped".to_string(),
                    },
                );
                let old_bundle = sdir.join("bundle");
                if old_bundle.exists() {
                    let _ = fs::remove_dir_all(&old_bundle);
                }
            }
        }
    }

    let effective_mode = resolve_rootfs_mode(
        &effective_policy.gvisor.rootfs_mode,
        opts.rootfs_mode.as_deref(),
        opts.rootfs_explicit,
        &flags,
        env::consts::OS,
    )?;
    let host_home_dir = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let host_plan_opt: Option<HostRootfsPlan> = if effective_mode == EffectiveRootfsMode::Host {
        let policy_bin_names = collect_policy_binary_names(&effective_policy);
        let host_plan = plan_host_rootfs(
            env::var_os("PATH").as_deref(),
            host_home_dir.as_deref(),
            opts.agent.clone(),
            &policy_bin_names,
        )?;
        effective_policy.apply_binary_aliases(&host_plan.binary_aliases, opts.agent.clone());
        Some(host_plan)
    } else {
        None
    };
    let extra_binary_aliases = host_plan_opt
        .as_ref()
        .map(|p| p.binary_aliases.clone())
        .unwrap_or_default();

    let host_mcp_bin = find_host_safe_fetch_mcp();
    let host_mcp_http_bridge = find_host_mcp_http_bridge();
    let host_kube_proxy_bin = find_host_kube_proxy();
    let host_kubeconfig_paths = resolve_host_kubeconfig_paths();
    let kube_seed_opt = if flags.kube_proxy_enabled() && effective_policy.kubernetes.enabled {
        match render_sandbox_kubeconfig_seed(&host_kubeconfig_paths, &effective_policy.kubernetes) {
            Ok(opt) => opt,
            Err(err) => {
                tracing::warn!(error = %err, "failed inspecting host kubeconfig; skipping sandbox kubeconfig seed");
                None
            }
        }
    } else {
        None
    };
    let kube_dry_active = host_kube_proxy_bin.is_some()
        && flags.kube_proxy_enabled()
        && effective_policy.kubernetes.enabled;
    let orca_bot_ctx = detect_orca_bot_session_context(&opts, &workdir, host_home_dir.as_deref());
    let orca_bot_real_cli = orca_bot_ctx.as_ref().and_then(|ctx| {
        find_host_orca_cli(
            ctx.real_cli_path.as_deref(),
            Some(Path::new(&ctx.user_data_path)),
        )
        .map(|p| p.to_string_lossy().into_owned())
    });
    let orca_bot_active = orca_bot_ctx.is_some()
        && flags.orca_bot_bridge_enabled()
        && effective_policy.orca_bot.enabled;
    let enabled_mcp_servers = effective_policy.enabled_mcp_servers();
    let gateway_active = flags.mcp_gateway_enabled() && !enabled_mcp_servers.is_empty();
    let gateway_server_names: Vec<String> = if gateway_active {
        enabled_mcp_servers.keys().cloned().collect()
    } else {
        Vec::new()
    };
    let guest_fingerprint = compute_current_guest_fingerprint();
    let mut active_features: Vec<String> = Vec::new();
    if guest_fingerprint.is_some() {
        active_features.push("guest_shim".to_string());
    }
    if kube_dry_active {
        active_features.push("kube_proxy".to_string());
        active_features.push("kube_live_seed".to_string());
    }
    let effective_git_parent = opts
        .git_parent_repo
        .unwrap_or(effective_policy.filesystem_policy.git_parent_repo_mount);
    if flags.git_parent_mount_enabled() && effective_git_parent != GitParentRepoMount::None {
        active_features.push("git_parent_repo".to_string());
    }
    if gateway_active {
        active_features.push("mcp_gateway".to_string());
    }
    if flags.git_sign_enabled() {
        active_features.push("git_sign".to_string());
    }
    if orca_bot_active {
        active_features.push("orca_bot_bridge".to_string());
    }
    let git_cred_active = flags.git_cred_enabled() && effective_policy.git_credentials.enabled;
    if git_cred_active {
        active_features.push("git_cred".to_string());
    }
    active_features.sort();
    let mut session = if opts.dry_run {
        let dry_bundle_dir = env::temp_dir().join("gshell-bundle-gs-dryrun000000");
        ActiveSession {
            sandbox_id: "gs-dryrun000000".to_string(),
            egress_uds: if cfg!(target_os = "macos") {
                None
            } else {
                Some(dry_bundle_dir.join("egress.sock"))
            },
            egress_tcp: if cfg!(target_os = "macos") {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            mcp_uds: if !cfg!(target_os = "macos") && host_mcp_bin.is_some() {
                Some(dry_bundle_dir.join("mcp.sock"))
            } else {
                None
            },
            mcp_tcp: if cfg!(target_os = "macos") && host_mcp_bin.is_some() {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            mcp_gateway_uds: if !cfg!(target_os = "macos") && gateway_active {
                Some(dry_bundle_dir.join("mcp-gateway.sock"))
            } else {
                None
            },
            mcp_gateway_tcp: if cfg!(target_os = "macos") && gateway_active {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            git_sign_uds: if !cfg!(target_os = "macos") && flags.git_sign_enabled() {
                Some(dry_bundle_dir.join("git-sign.sock"))
            } else {
                None
            },
            git_sign_tcp: if cfg!(target_os = "macos") && flags.git_sign_enabled() {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            kube_proxy_uds: if !cfg!(target_os = "macos") && kube_dry_active {
                Some(dry_bundle_dir.join("kube.sock"))
            } else {
                None
            },
            kube_proxy_tcp: if cfg!(target_os = "macos") && kube_dry_active {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            kube_seed_dir: if kube_dry_active {
                Some(dry_bundle_dir.join("kube-seed"))
            } else {
                None
            },
            orca_bot_rpc_uds: if !cfg!(target_os = "macos") && orca_bot_active {
                Some(dry_bundle_dir.join("orca-bot-rpc.sock"))
            } else {
                None
            },
            orca_bot_rpc_tcp: if cfg!(target_os = "macos") && orca_bot_active {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            orca_bot_mcp_uds: if !cfg!(target_os = "macos")
                && orca_bot_active
                && effective_policy.orca_bot.allow_bot_mcps
            {
                Some(dry_bundle_dir.join("orca-bot-mcp.sock"))
            } else {
                None
            },
            orca_bot_mcp_tcp: if cfg!(target_os = "macos")
                && orca_bot_active
                && effective_policy.orca_bot.allow_bot_mcps
            {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            orca_bot_runtime_id: orca_bot_active.then(|| "gshell-orca-bot-dryrun".to_string()),
            git_cred_uds: if !cfg!(target_os = "macos") && git_cred_active {
                Some(dry_bundle_dir.join("git-cred.sock"))
            } else {
                None
            },
            git_cred_tcp: if cfg!(target_os = "macos") && git_cred_active {
                Some("127.0.0.1:0".parse().expect("valid loopback addr"))
            } else {
                None
            },
            hmac_secret: "0".repeat(64),
            host_bridges: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            standalone_proxy: None,
            standalone_mcp_bridge: None,
            standalone_mcp_gateway: None,
            standalone_git_sign: None,
            standalone_kube_proxy: None,
            standalone_orca_bot_rpc: None,
            standalone_orca_bot_mcp: None,
            standalone_git_cred: None,
            standalone_dir: None,
            deregistered: true,
        }
    } else if opts.standalone {
        start_standalone_session(
            &effective_policy,
            &flags,
            &enabled_mcp_servers,
            host_mcp_http_bridge.as_deref(),
            orca_bot_ctx.as_ref(),
        )?
    } else {
        let mut reg_opts = opts.clone();
        if let Some(ref key) = effective_persist
            && reg_opts.name.is_none()
        {
            reg_opts.name = Some(format!("persist:{key}"));
        }
        let snapshot = policy_snapshot_opt
            .clone()
            .expect("policy snapshot fetched for non-dry-run managed/unmanaged launch");
        let mut base_for_bridges = base_policy.clone();
        if !extra_binary_aliases.is_empty() {
            base_for_bridges.apply_binary_aliases(&extra_binary_aliases, opts.agent.clone());
        }
        // Validate MCP isolation plans before starting mcp_gateway.
        let _mcp_plans =
            crate::host_bridges::plan_mcp_isolations(&socket_path, &enabled_mcp_servers, &flags)?;
        start_ai_sandbox_session(
            &reg_opts,
            &workdir,
            &socket_path,
            base_for_bridges,
            snapshot,
            guest_fingerprint.clone(),
            active_features.clone(),
            orca_bot_ctx.clone(),
        )?
    };

    let mut resolved = resolve_sandbox_mounts_full(
        &effective_policy,
        &opts,
        &workdir,
        effective_mode,
        host_home_dir.as_deref(),
        host_plan_opt
            .as_ref()
            .map(|p| p.binds.as_slice())
            .unwrap_or(&[]),
        flags.git_parent_mount_enabled(),
    )?;

    for (k, v) in &opts.extra_env {
        resolved.extra_env.insert(k.clone(), v.clone());
    }
    // Host-only bot credentials must never enter the guest sandbox environment.
    resolved.extra_env.remove("ORCA_BOT_TOOLS_TOKEN");
    resolved.extra_env.remove("ORCA_MCP_TOKEN");
    if debug_enabled && !resolved.extra_env.contains_key("GSHELL_DEBUG") {
        resolved
            .extra_env
            .insert("GSHELL_DEBUG".to_string(), "1".to_string());
    }
    if let Some(ref agent) = opts.agent {
        let spec = agent.resolve_spec();
        let cmd_matches_agent = opts
            .command
            .first()
            .and_then(|c| Path::new(c).file_name())
            .and_then(|n| n.to_str())
            == Some(spec.effective_binary());
        if spec.enable_keyring
            && cmd_matches_agent
            && !resolved.extra_env.contains_key("GSHELL_ENABLE_KEYRING")
            && !effective_policy
                .env
                .set
                .contains_key("GSHELL_ENABLE_KEYRING")
        {
            resolved
                .extra_env
                .insert("GSHELL_ENABLE_KEYRING".to_string(), "1".to_string());
        }
    }
    if flags.git_sign_enabled() && opts.agent.is_some() {
        let gs_cfg = discover_host_git_sign_config();
        if gs_cfg.format == GitSignFormat::Ssh && gs_cfg.signing_key.is_some() {
            resolved
                .extra_env
                .insert("GSHELL_GIT_SIGN_FORMAT".to_string(), "ssh".to_string());
        }
    }

    if let Some(ref host_plan) = host_plan_opt {
        let mut merged_binds: BTreeMap<String, HostBindMount> = BTreeMap::new();
        for bind in &host_plan.binds {
            merged_binds.insert(bind.guest_path.clone(), bind.clone());
        }
        // Policy, agent-dot, and explicit CLI mounts take precedence on path collision.
        for bind in resolved.host_binds {
            merged_binds.insert(bind.guest_path.clone(), bind);
        }
        let mut path_dirs = host_plan.guest_path_dirs.clone();
        if let Some(raw_path) = env::var_os("PATH") {
            let mut extra_ro_dirs: Vec<String> = Vec::new();
            for dir in std::env::split_paths(&raw_path) {
                let dir_str = dir.to_string_lossy().into_owned();
                if dir.is_absolute()
                    && !path_dirs.iter().any(|d| d == &dir_str)
                    && !extra_ro_dirs.iter().any(|d| d == &dir_str)
                    && merged_binds
                        .values()
                        .any(|b| b.read_only && dir.starts_with(Path::new(&b.guest_path)))
                {
                    extra_ro_dirs.push(dir_str);
                }
            }
            if !extra_ro_dirs.is_empty() {
                let insert_at = path_dirs
                    .iter()
                    .position(|d| {
                        matches!(
                            d.as_str(),
                            "/usr/local/sbin"
                                | "/usr/local/bin"
                                | "/usr/sbin"
                                | "/usr/bin"
                                | "/sbin"
                                | "/bin"
                        )
                    })
                    .unwrap_or(path_dirs.len());
                path_dirs.splice(insert_at..insert_at, extra_ro_dirs);
            }
        }
        if let Some(ref mcp_bin) = host_mcp_bin {
            merged_binds
                .entry("/opt/gshell-bin/gshell-safe-fetch-mcp".to_string())
                .or_insert(HostBindMount {
                    host_path: mcp_bin.clone(),
                    guest_path: "/opt/gshell-bin/gshell-safe-fetch-mcp".to_string(),
                    read_only: true,
                });
        }
        if let Some(ref gw_bin) = host_mcp_http_bridge {
            merged_binds
                .entry("/opt/gshell-bin/gshell-mcp-bridge".to_string())
                .or_insert(HostBindMount {
                    host_path: gw_bin.clone(),
                    guest_path: "/opt/gshell-bin/gshell-mcp-bridge".to_string(),
                    read_only: true,
                });
        }
        if host_mcp_bin.is_some() || host_mcp_http_bridge.is_some() {
            if path_dirs.is_empty() {
                for std_dir in [
                    "/usr/local/sbin",
                    "/usr/local/bin",
                    "/usr/sbin",
                    "/usr/bin",
                    "/sbin",
                    "/bin",
                ] {
                    path_dirs.push(std_dir.to_string());
                }
            }
            if !path_dirs.iter().any(|d| d == "/opt/gshell-bin") {
                path_dirs.push("/opt/gshell-bin".to_string());
            }
        }
        resolved.host_binds = merged_binds.into_values().collect();
        resolved
            .extra_deny_paths
            .extend(host_plan.extra_deny_paths.iter().cloned());
        resolved.extra_deny_paths.sort();
        resolved.extra_deny_paths.dedup();
        if !path_dirs.is_empty() {
            resolved
                .extra_env
                .insert("PATH".to_string(), path_dirs.join(":"));
        }
    }

    if effective_mode == EffectiveRootfsMode::Host {
        let already_set = rustup_home_already_set(
            effective_policy.env.set.contains_key("RUSTUP_HOME"),
            effective_policy
                .env
                .pass_through
                .iter()
                .any(|k| k == "RUSTUP_HOME"),
            env::var_os("RUSTUP_HOME").is_some(),
            resolved.extra_env.contains_key("RUSTUP_HOME"),
        );
        let host_bound = host_plan_opt
            .as_ref()
            .and_then(|p| p.rustup_home.as_deref());
        if let Some(value) = rustup_home_default(host_bound, already_set) {
            resolved.extra_env.insert("RUSTUP_HOME".to_string(), value);
        }
    }

    if !opts.dry_run && !opts.standalone {
        check_host_mounts_via_daemon(
            &socket_path,
            &mut resolved.host_binds,
            host_home_dir.as_deref(),
            managed_mode,
        )?;
    }

    let bundle_dir = if let Some(ref session_key) = effective_persist {
        crate::session::session_dir_for(session_key).join("bundle")
    } else {
        env::temp_dir().join(format!("gshell-bundle-{}", session.sandbox_id))
    };
    let bundle_dir = if !opts.dry_run {
        fs::create_dir_all(&bundle_dir)
            .map_err(|e| format!("failed to create bundle dir {}: {e}", bundle_dir.display()))?;
        let _ = fs::set_permissions(&bundle_dir, fs::Permissions::from_mode(0o700));
        fs::canonicalize(&bundle_dir).unwrap_or(bundle_dir)
    } else {
        bundle_dir
    };

    let host_rootfs_mode = effective_mode == EffectiveRootfsMode::Host;
    if opts.agent == Some(AgentKind::Claude) {
        let host_claude_json = host_home_dir
            .as_ref()
            .map(|h| h.join(".claude.json"))
            .filter(|p| fs::metadata(p).map(|m| m.is_file()).unwrap_or(false));
        let guest_shim_cmd: Option<&str> = if host_rootfs_mode {
            Some("/run/gshell/gshell-guest")
        } else if opts.rootfs.join("usr/local/bin/gshell-guest").exists() {
            Some("/usr/local/bin/gshell-guest")
        } else {
            None
        };
        let safe_fetch_cmd: Option<&str> = if session.mcp_uds.is_some() || session.mcp_tcp.is_some()
        {
            guest_shim_cmd
        } else {
            None
        };
        let gateway_cmd: Option<&str> = if (session.mcp_gateway_uds.is_some()
            || session.mcp_gateway_tcp.is_some())
            && !gateway_server_names.is_empty()
        {
            guest_shim_cmd
        } else {
            None
        };
        if host_claude_json.is_some() || safe_fetch_cmd.is_some() || gateway_cmd.is_some() {
            let seed_path = bundle_dir.join(".gshell-seed-claude.json");
            let (guest_path, read_only, mode) = if cfg!(target_os = "macos") {
                ("/root/.claude.json", false, 0o600)
            } else {
                ("/run/gshell/claude.json.seed", true, 0o444)
            };
            if !resolved
                .host_binds
                .iter()
                .any(|b| b.guest_path == guest_path)
            {
                let mut seed_ok = true;
                if !opts.dry_run {
                    match build_claude_seed_json(
                        host_claude_json.as_deref(),
                        safe_fetch_cmd,
                        gateway_cmd,
                        &gateway_server_names,
                    ) {
                        Ok(Some(bytes)) => match fs::write(&seed_path, bytes) {
                            Ok(()) => {
                                let _ = fs::set_permissions(
                                    &seed_path,
                                    fs::Permissions::from_mode(mode),
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    dest = %seed_path.display(),
                                    error = %err,
                                    "failed to write .claude.json seed"
                                );
                                seed_ok = false;
                            }
                        },
                        Ok(None) => {
                            seed_ok = false;
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "failed to build .claude.json seed"
                            );
                            seed_ok = false;
                        }
                    }
                }
                if seed_ok {
                    resolved.host_binds.push(HostBindMount {
                        host_path: seed_path,
                        guest_path: guest_path.to_string(),
                        read_only,
                    });
                }
            }
        }
    }

    if let Some(ref home) = host_home_dir
        && opts.agent.is_some()
    {
        let host_gitconfig = home.join(".gitconfig");
        if fs::metadata(&host_gitconfig)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            let seed_path = bundle_dir.join(".gshell-seed-gitconfig");
            let guest_path = if cfg!(target_os = "macos") {
                "/root/.gitconfig"
            } else {
                "/run/gshell/gitconfig.seed"
            };
            if !resolved
                .host_binds
                .iter()
                .any(|b| b.guest_path == guest_path)
            {
                let mut seed_ok = true;
                if !opts.dry_run {
                    match fs::copy(&host_gitconfig, &seed_path) {
                        Ok(_) => {
                            let _ =
                                fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o444));
                        }
                        Err(err) => {
                            tracing::warn!(
                                src = %host_gitconfig.display(),
                                error = %err,
                                "failed to copy host .gitconfig seed"
                            );
                            seed_ok = false;
                        }
                    }
                }
                if seed_ok {
                    resolved.host_binds.push(HostBindMount {
                        host_path: seed_path,
                        guest_path: guest_path.to_string(),
                        read_only: true,
                    });
                }
            }
        }
    }

    if session.kube_proxy_uds.is_some() || session.kube_proxy_tcp.is_some() {
        if let Some(ref seed_dir) = session.kube_seed_dir {
            let guest_path = "/run/gshell/kube-seed";
            if !resolved
                .host_binds
                .iter()
                .any(|b| b.guest_path == guest_path)
            {
                resolved.host_binds.push(HostBindMount {
                    host_path: seed_dir.clone(),
                    guest_path: guest_path.to_string(),
                    read_only: true,
                });
            }
        } else if let Some((ref seed_yaml, _)) = kube_seed_opt {
            let seed_path = bundle_dir.join(".gshell-seed-kubeconfig");
            let guest_path = "/run/gshell/kubeconfig.seed";
            if !resolved
                .host_binds
                .iter()
                .any(|b| b.guest_path == guest_path)
            {
                let mut seed_ok = true;
                if !opts.dry_run {
                    match fs::write(&seed_path, seed_yaml.as_bytes()) {
                        Ok(()) => {
                            let _ =
                                fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o444));
                        }
                        Err(err) => {
                            tracing::warn!(
                                dest = %seed_path.display(),
                                error = %err,
                                "failed writing .gshell-seed-kubeconfig"
                            );
                            seed_ok = false;
                        }
                    }
                }
                if seed_ok {
                    resolved.host_binds.push(HostBindMount {
                        host_path: seed_path,
                        guest_path: guest_path.to_string(),
                        read_only: true,
                    });
                }
            }
        }
    }

    let runtime_bin_name = if cfg!(target_os = "macos") {
        "sentrydarwin"
    } else {
        "runsc"
    };
    let runtime_bin_dir = find_runtime_binary(runtime_bin_name).and_then(|p| {
        fs::canonicalize(&p)
            .unwrap_or(p)
            .parent()
            .map(Path::to_path_buf)
    });
    let systemd_bus_path =
        if cfg!(target_os = "linux") && find_executable_on_path("systemd-run").is_some() {
            env::var_os("XDG_RUNTIME_DIR")
                .map(|d| PathBuf::from(d).join("bus"))
                .filter(|p| p.exists())
        } else {
            None
        };

    let rootfs_dir = if host_rootfs_mode {
        bundle_dir.join("rootfs")
    } else if !opts.dry_run && opts.rootfs.exists() {
        fs::canonicalize(&opts.rootfs).unwrap_or_else(|_| opts.rootfs.clone())
    } else {
        opts.rootfs.clone()
    };

    let guest_shim_host = if host_rootfs_mode {
        match find_guest_shim_binary() {
            Some(p) => Some(p),
            None if opts.dry_run => None,
            None => {
                session.cleanup();
                return Err(
                    "required companion binary 'gshell-guest' not found beside gshell or on PATH; run scripts/setup-gshell.sh"
                        .to_string(),
                );
            }
        }
    } else {
        None
    };

    if let Some(ref host_plan) = host_plan_opt
        && !opts.dry_run
        && let Err(err) = materialize_host_skeleton(&rootfs_dir, host_plan, &resolved.host_binds)
    {
        session.cleanup();
        let _ = fs::remove_dir_all(&bundle_dir);
        return Err(err);
    }

    #[cfg(target_os = "linux")]
    let (terminal, console_size) =
        if !opts.dry_run && flags.pty_enabled() && crate::tty::is_interactive_tty() {
            (true, crate::tty::query_winsize(libc::STDIN_FILENO))
        } else {
            (false, None)
        };
    #[cfg(not(target_os = "linux"))]
    let (terminal, console_size) = (false, None);

    let compile_input = SandboxCompileInput {
        sandbox_id: session.sandbox_id.clone(),
        rootfs_dir,
        bundle_dir: bundle_dir.clone(),
        workdir_guest: resolved.workdir_guest,
        command: opts.command.clone(),
        extra_env: resolved.extra_env,
        host_binds: resolved.host_binds,
        egress_uds_host: session.egress_uds.clone(),
        macos_proxy_addr: session.egress_tcp,
        mcp_uds_host: session.mcp_uds.clone(),
        macos_mcp_addr: session.mcp_tcp,
        mcp_gateway_uds_host: session.mcp_gateway_uds.clone(),
        macos_mcp_gateway_addr: session.mcp_gateway_tcp,
        git_sign_uds_host: session.git_sign_uds.clone(),
        macos_git_sign_addr: session.git_sign_tcp,
        kube_proxy_uds_host: session.kube_proxy_uds.clone(),
        macos_kube_proxy_addr: session.kube_proxy_tcp,
        orca_bot_rpc_uds_host: session.orca_bot_rpc_uds.clone(),
        macos_orca_bot_rpc_addr: session.orca_bot_rpc_tcp,
        orca_bot_mcp_uds_host: session.orca_bot_mcp_uds.clone(),
        macos_orca_bot_mcp_addr: session.orca_bot_mcp_tcp,
        orca_bot_runtime_id: session.orca_bot_runtime_id.clone(),
        orca_bot_real_cli: if session.orca_bot_rpc_uds.is_some()
            || session.orca_bot_rpc_tcp.is_some()
        {
            orca_bot_real_cli
        } else {
            None
        },
        git_cred_uds_host: session.git_cred_uds.clone(),
        macos_git_cred_addr: session.git_cred_tcp,
        guest_proxy_port: 3128,
        hmac_secret: session.hmac_secret.clone(),
        extra_deny_paths: resolved.extra_deny_paths,
        runtime_bin_dir,
        host_home_dir,
        systemd_bus_path,
        active_agent: opts.agent.clone(),
        host_rootfs_mode,
        guest_shim_host,
        terminal: if effective_persist.is_some() {
            false
        } else {
            terminal
        },
        console_size: if effective_persist.is_some() {
            None
        } else {
            console_size
        },
        persist_init: effective_persist.is_some(),
    };

    #[cfg(target_os = "linux")]
    if let (Some(session_key), Some(sdir)) = (&effective_persist, &persist_session_dir) {
        let result = run_persistent_create_start_exec(
            &effective_policy,
            &compile_input,
            &flags,
            &opts,
            &mut session,
            &bundle_dir,
            sdir,
            session_key,
            &workdir,
            terminal,
            console_size,
            persist_lock,
            runtime_path_override.as_deref(),
            managed_mode,
            start_instant,
            telemetry,
        );
        session.cleanup();
        return result;
    }

    let result = run_platform_plan(
        &effective_policy,
        &compile_input,
        &flags,
        &opts,
        &mut session,
        &bundle_dir,
        runtime_path_override.as_deref(),
        managed_mode,
        start_instant,
        telemetry,
    );

    session.cleanup();
    if !opts.dry_run {
        let _ = fs::remove_dir_all(&bundle_dir);
    }
    result
}

/// Starts an in-process egress proxy session for `gshell run --standalone`.
///
/// Generates a fresh `gs-<12-hex>` sandbox ID and 256-bit HMAC secret locally
/// without contacting `gshelld`.
fn start_standalone_session(
    policy: &PolicyManifest,
    flags: &FeatureFlags,
    enabled_mcp_servers: &BTreeMap<String, McpServerRule>,
    host_mcp_http_bridge: Option<&Path>,
    orca_bot: Option<&OrcaBotSessionContext>,
) -> Result<ActiveSession, String> {
    let tok =
        generate_capability_token().map_err(|e| format!("failed to generate sandbox ID: {e}"))?;
    let sandbox_id = format!("gs-{}", &tok[..12]);
    let hmac_secret =
        generate_capability_token().map_err(|e| format!("failed to generate HMAC secret: {e}"))?;

    let proxy_cfg = ProxySessionConfig {
        sandbox_id: sandbox_id.clone(),
        policy: Arc::new(policy.clone()),
        hmac_secret: hmac_secret.clone(),
        require_hmac: true,
        flags: flags.clone(),
        host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        upstream_proxy: None,
    };
    let gateway_active = flags.mcp_gateway_enabled() && !enabled_mcp_servers.is_empty();

    if cfg!(target_os = "macos") {
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        let handle = start_tcp_proxy(addr, proxy_cfg, None)?;
        let bound = handle.local_tcp_addr();
        let (standalone_mcp_bridge, mcp_tcp) = if let Some(mcp_binary) = find_host_safe_fetch_mcp()
        {
            let mcp_handle = start_tcp_mcp_bridge(
                addr,
                McpBridgeConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    mcp_binary,
                    max_concurrent: 8,
                },
            )
            .inspect_err(|_e| {
                handle.shutdown();
            })?;
            let bound_mcp = mcp_handle.local_tcp_addr();
            (Some(mcp_handle), bound_mcp)
        } else {
            (None, None)
        };
        let (standalone_mcp_gateway, mcp_gateway_tcp) = if gateway_active {
            let gw_handle = start_tcp_mcp_gateway(
                addr,
                McpGatewayConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    servers: enabled_mcp_servers.clone(),
                    http_bridge_binary: host_mcp_http_bridge.map(Path::to_path_buf),
                    max_concurrent: 16,
                },
            )
            .inspect_err(|_e| {
                if let Some(ref mcp) = standalone_mcp_bridge {
                    mcp.shutdown();
                }
                handle.shutdown();
            })?;
            let bound_gw = gw_handle.local_tcp_addr();
            (Some(gw_handle), bound_gw)
        } else {
            (None, None)
        };
        let (standalone_git_sign, git_sign_tcp) = if flags.git_sign_enabled() {
            let gs_handle = start_tcp_git_sign_bridge(
                addr,
                GitSignBridgeConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    max_concurrent: 2,
                },
                None,
            )
            .inspect_err(|_e| {
                if let Some(ref gw) = standalone_mcp_gateway {
                    gw.shutdown();
                }
                if let Some(ref mcp) = standalone_mcp_bridge {
                    mcp.shutdown();
                }
                handle.shutdown();
            })?;
            let bound_gs = gs_handle.local_tcp_addr();
            (Some(gs_handle), bound_gs)
        } else {
            (None, None)
        };
        let (standalone_kube_proxy, kube_proxy_tcp, kube_seed_dir) = if flags.kube_proxy_enabled()
            && policy.kubernetes.enabled
        {
            if let Some(kube_proxy_binary) = find_host_kube_proxy() {
                let kubeconfig_paths = resolve_host_kubeconfig_paths();
                let seed_dir = default_runtime_dir().join("kube-seed").join(&sandbox_id);
                let seed_ok = match render_sandbox_kubeconfig_seed_or_empty(
                    &kubeconfig_paths,
                    &policy.kubernetes,
                ) {
                    Ok((yaml, _)) => write_kube_seed_atomic(&seed_dir, &yaml).is_ok(),
                    Err(_) => write_kube_seed_atomic(
                        &seed_dir,
                        "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
                    )
                    .is_ok(),
                };
                let internal_dir = default_runtime_dir()
                    .join("kube-internal")
                    .join(&sandbox_id);
                let seed_opt = seed_ok.then_some(seed_dir.clone());
                match start_tcp_kube_proxy_bridge(
                    addr,
                    KubeProxyConfig {
                        sandbox_id: sandbox_id.clone(),
                        hmac_secret: hmac_secret.clone(),
                        policy: policy.kubernetes.clone(),
                        internal_dir,
                        seed_dir: seed_opt.clone(),
                        kube_proxy_binary,
                        kubeconfig_paths,
                        max_concurrent: 32,
                    },
                    None,
                ) {
                    Ok(kp_handle) => {
                        let bound_kp = kp_handle.local_tcp_addr();
                        (Some(kp_handle), bound_kp, seed_opt)
                    }
                    Err(err) => {
                        let _ = fs::remove_dir_all(&seed_dir);
                        tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed starting standalone TCP kube-proxy");
                        (None, None, None)
                    }
                }
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        let (
            standalone_orca_bot_rpc,
            orca_bot_rpc_tcp,
            standalone_orca_bot_mcp,
            orca_bot_mcp_tcp,
            orca_bot_runtime_id,
        ) = if let Some(bot_ctx) = orca_bot {
            if flags.orca_bot_bridge_enabled() && policy.orca_bot.enabled {
                let udp = PathBuf::from(&bot_ctx.user_data_path);
                let init_rt = read_host_orca_runtime(&udp)
                    .map(|r| r.runtime_id)
                    .ok()
                    .or_else(|| bot_ctx.runtime_source_incarnation.clone())
                    .unwrap_or_else(|| "gshell-orca-bot".to_string());
                let rpc = start_tcp_orca_bot_rpc_bridge(
                    addr,
                    OrcaBotRpcConfig {
                        sandbox_id: sandbox_id.clone(),
                        hmac_secret: hmac_secret.clone(),
                        policy: policy.orca_bot.clone(),
                        user_data_path: udp.clone(),
                        initial_runtime_id: init_rt.clone(),
                    },
                    None,
                )
                .ok();
                let rpc_addr = rpc.as_ref().and_then(|h| h.local_tcp_addr());
                let (mcp, mcp_addr) = if policy.orca_bot.allow_bot_mcps {
                    let cli = find_host_orca_cli(bot_ctx.real_cli_path.as_deref(), Some(&udp));
                    let h = start_tcp_orca_bot_mcp_bridge(
                        addr,
                        OrcaBotMcpConfig {
                            sandbox_id: sandbox_id.clone(),
                            hmac_secret: hmac_secret.clone(),
                            policy: policy.orca_bot.clone(),
                            context: bot_ctx.clone(),
                            real_cli_path: cli,
                        },
                        None,
                    )
                    .ok();
                    let a = h.as_ref().and_then(|mh| mh.local_tcp_addr());
                    (h, a)
                } else {
                    (None, None)
                };
                let rt_opt = rpc.as_ref().map(|_| init_rt);
                (rpc, rpc_addr, mcp, mcp_addr, rt_opt)
            } else {
                (None, None, None, None, None)
            }
        } else {
            (None, None, None, None, None)
        };
        let (standalone_git_cred, git_cred_tcp) = if flags.git_cred_enabled()
            && policy.git_credentials.enabled
        {
            match start_tcp_git_cred_bridge(
                addr,
                GitCredConfig::new(
                    sandbox_id.clone(),
                    hmac_secret.clone(),
                    policy.git_credentials.clone(),
                ),
                None,
            ) {
                Ok(h) => {
                    let b = h.local_tcp_addr();
                    (Some(h), b)
                }
                Err(err) => {
                    tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed starting standalone TCP git-cred");
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        Ok(ActiveSession {
            sandbox_id,
            egress_uds: None,
            egress_tcp: bound,
            mcp_uds: None,
            mcp_tcp,
            mcp_gateway_uds: None,
            mcp_gateway_tcp,
            git_sign_uds: None,
            git_sign_tcp,
            kube_proxy_uds: None,
            kube_proxy_tcp,
            kube_seed_dir,
            orca_bot_rpc_uds: None,
            orca_bot_rpc_tcp,
            orca_bot_mcp_uds: None,
            orca_bot_mcp_tcp,
            orca_bot_runtime_id,
            git_cred_uds: None,
            git_cred_tcp,
            hmac_secret,
            host_bridges: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            standalone_proxy: Some(handle),
            standalone_mcp_bridge,
            standalone_mcp_gateway,
            standalone_git_sign,
            standalone_kube_proxy,
            standalone_orca_bot_rpc,
            standalone_orca_bot_mcp,
            standalone_git_cred,
            standalone_dir: None,
            deregistered: false,
        })
    } else {
        let dir = default_runtime_dir().join("standalone").join(&sandbox_id);
        ensure_user_scoped_dir(&dir)?;
        let uds_path = dir.join("egress.sock");
        let handle = start_uds_proxy(&uds_path, proxy_cfg, None)?;
        let actual_uds = handle.uds_path().map(Path::to_path_buf).or(Some(uds_path));
        let (standalone_mcp_bridge, mcp_uds) = if let Some(mcp_binary) = find_host_safe_fetch_mcp()
        {
            let mcp_sock = dir.join("mcp.sock");
            let mcp_handle = start_uds_mcp_bridge(
                &mcp_sock,
                McpBridgeConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    mcp_binary,
                    max_concurrent: 8,
                },
            )
            .inspect_err(|_e| {
                handle.shutdown();
                let _ = fs::remove_dir_all(&dir);
            })?;
            let actual_mcp = mcp_handle
                .uds_path()
                .map(Path::to_path_buf)
                .or(Some(mcp_sock));
            (Some(mcp_handle), actual_mcp)
        } else {
            (None, None)
        };
        let (standalone_mcp_gateway, mcp_gateway_uds) = if gateway_active {
            let gw_sock = dir.join("mcp-gateway.sock");
            let gw_handle = start_uds_mcp_gateway(
                &gw_sock,
                McpGatewayConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    servers: enabled_mcp_servers.clone(),
                    http_bridge_binary: host_mcp_http_bridge.map(Path::to_path_buf),
                    max_concurrent: 16,
                },
            )
            .inspect_err(|_e| {
                if let Some(ref mcp) = standalone_mcp_bridge {
                    mcp.shutdown();
                }
                handle.shutdown();
                let _ = fs::remove_dir_all(&dir);
            })?;
            let actual_gw = gw_handle
                .uds_path()
                .map(Path::to_path_buf)
                .or(Some(gw_sock));
            (Some(gw_handle), actual_gw)
        } else {
            (None, None)
        };
        let (standalone_git_sign, git_sign_uds) = if flags.git_sign_enabled() {
            let gs_sock = dir.join("git-sign.sock");
            let gs_handle = start_uds_git_sign_bridge(
                &gs_sock,
                GitSignBridgeConfig {
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    max_concurrent: 2,
                },
                None,
            )
            .inspect_err(|_e| {
                if let Some(ref gw) = standalone_mcp_gateway {
                    gw.shutdown();
                }
                if let Some(ref mcp) = standalone_mcp_bridge {
                    mcp.shutdown();
                }
                handle.shutdown();
                let _ = fs::remove_dir_all(&dir);
            })?;
            let actual_gs = gs_handle
                .uds_path()
                .map(Path::to_path_buf)
                .or(Some(gs_sock));
            (Some(gs_handle), actual_gs)
        } else {
            (None, None)
        };
        let (standalone_kube_proxy, kube_proxy_uds, kube_seed_dir) = if flags.kube_proxy_enabled()
            && policy.kubernetes.enabled
        {
            if let Some(kube_proxy_binary) = find_host_kube_proxy() {
                let kubeconfig_paths = resolve_host_kubeconfig_paths();
                let seed_dir = default_runtime_dir().join("kube-seed").join(&sandbox_id);
                let seed_ok = match render_sandbox_kubeconfig_seed_or_empty(
                    &kubeconfig_paths,
                    &policy.kubernetes,
                ) {
                    Ok((yaml, _)) => write_kube_seed_atomic(&seed_dir, &yaml).is_ok(),
                    Err(_) => write_kube_seed_atomic(
                        &seed_dir,
                        "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n",
                    )
                    .is_ok(),
                };
                let kp_sock = dir.join("kube.sock");
                let internal_dir = default_runtime_dir()
                    .join("kube-internal")
                    .join(&sandbox_id);
                let seed_opt = seed_ok.then_some(seed_dir.clone());
                match start_uds_kube_proxy_bridge(
                    &kp_sock,
                    KubeProxyConfig {
                        sandbox_id: sandbox_id.clone(),
                        hmac_secret: hmac_secret.clone(),
                        policy: policy.kubernetes.clone(),
                        internal_dir,
                        seed_dir: seed_opt.clone(),
                        kube_proxy_binary,
                        kubeconfig_paths,
                        max_concurrent: 32,
                    },
                    None,
                ) {
                    Ok(kp_handle) => {
                        let actual_kp = kp_handle
                            .uds_path()
                            .map(Path::to_path_buf)
                            .or(Some(kp_sock));
                        (Some(kp_handle), actual_kp, seed_opt)
                    }
                    Err(err) => {
                        let _ = fs::remove_dir_all(&seed_dir);
                        tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed starting standalone UDS kube-proxy");
                        (None, None, None)
                    }
                }
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        let (
            standalone_orca_bot_rpc,
            orca_bot_rpc_uds,
            standalone_orca_bot_mcp,
            orca_bot_mcp_uds,
            orca_bot_runtime_id,
        ) = if let Some(bot_ctx) = orca_bot {
            if flags.orca_bot_bridge_enabled() && policy.orca_bot.enabled {
                let udp = PathBuf::from(&bot_ctx.user_data_path);
                let init_rt = read_host_orca_runtime(&udp)
                    .map(|r| r.runtime_id)
                    .ok()
                    .or_else(|| bot_ctx.runtime_source_incarnation.clone())
                    .unwrap_or_else(|| "gshell-orca-bot".to_string());
                let rpc_sock = dir.join("orca-bot-rpc.sock");
                let rpc = start_uds_orca_bot_rpc_bridge(
                    &rpc_sock,
                    OrcaBotRpcConfig {
                        sandbox_id: sandbox_id.clone(),
                        hmac_secret: hmac_secret.clone(),
                        policy: policy.orca_bot.clone(),
                        user_data_path: udp.clone(),
                        initial_runtime_id: init_rt.clone(),
                    },
                    None,
                )
                .ok();
                let actual_rpc = rpc
                    .as_ref()
                    .and_then(|h| h.uds_path().map(Path::to_path_buf));
                let (mcp, actual_mcp) = if policy.orca_bot.allow_bot_mcps {
                    let mcp_sock = dir.join("orca-bot-mcp.sock");
                    let cli = find_host_orca_cli(bot_ctx.real_cli_path.as_deref(), Some(&udp));
                    let h = start_uds_orca_bot_mcp_bridge(
                        &mcp_sock,
                        OrcaBotMcpConfig {
                            sandbox_id: sandbox_id.clone(),
                            hmac_secret: hmac_secret.clone(),
                            policy: policy.orca_bot.clone(),
                            context: bot_ctx.clone(),
                            real_cli_path: cli,
                        },
                        None,
                    )
                    .ok();
                    let p = h
                        .as_ref()
                        .and_then(|mh| mh.uds_path().map(Path::to_path_buf));
                    (h, p)
                } else {
                    (None, None)
                };
                let rt_opt = rpc.as_ref().map(|_| init_rt);
                (rpc, actual_rpc, mcp, actual_mcp, rt_opt)
            } else {
                (None, None, None, None, None)
            }
        } else {
            (None, None, None, None, None)
        };
        let (standalone_git_cred, git_cred_uds) = if flags.git_cred_enabled()
            && policy.git_credentials.enabled
        {
            let gc_sock = dir.join("git-cred.sock");
            match start_uds_git_cred_bridge(
                &gc_sock,
                GitCredConfig::new(
                    sandbox_id.clone(),
                    hmac_secret.clone(),
                    policy.git_credentials.clone(),
                ),
                None,
            ) {
                Ok(h) => {
                    let p = h.uds_path().map(Path::to_path_buf).or(Some(gc_sock));
                    (Some(h), p)
                }
                Err(err) => {
                    tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed starting standalone UDS git-cred");
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        Ok(ActiveSession {
            sandbox_id,
            egress_uds: actual_uds,
            egress_tcp: None,
            mcp_uds,
            mcp_tcp: None,
            mcp_gateway_uds,
            mcp_gateway_tcp: None,
            git_sign_uds,
            git_sign_tcp: None,
            kube_proxy_uds,
            kube_proxy_tcp: None,
            kube_seed_dir,
            orca_bot_rpc_uds,
            orca_bot_rpc_tcp: None,
            orca_bot_mcp_uds,
            orca_bot_mcp_tcp: None,
            orca_bot_runtime_id,
            git_cred_uds,
            git_cred_tcp: None,
            hmac_secret,
            host_bridges: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            standalone_proxy: Some(handle),
            standalone_mcp_bridge,
            standalone_mcp_gateway,
            standalone_git_sign,
            standalone_kube_proxy,
            standalone_orca_bot_rpc,
            standalone_orca_bot_mcp,
            standalone_git_cred,
            standalone_dir: Some(dir),
            deregistered: false,
        })
    }
}

/// Registers a sandbox with `penguin-ai-sandbox` using this launcher's own PID,
/// then starts in-process [`crate::host_bridges::HostBridges`] chained to the
/// daemon's upstream `SandboxEgressProxy`.
#[allow(clippy::too_many_arguments)]
fn start_ai_sandbox_session(
    opts: &RunOptions,
    workdir: &Path,
    socket_path: &Path,
    base_policy: PolicyManifest,
    initial_snapshot: AiSandboxPolicySnapshot,
    guest_fingerprint: Option<String>,
    features: Vec<String>,
    orca_bot: Option<OrcaBotSessionContext>,
) -> Result<ActiveSession, String> {
    let tok =
        generate_capability_token().map_err(|e| format!("failed to generate sandbox ID: {e}"))?;
    let sandbox_id = format!("gs-{}", &tok[..12]);
    let hmac_secret =
        generate_capability_token().map_err(|e| format!("failed to generate HMAC secret: {e}"))?;
    let agent = opts
        .agent
        .as_ref()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| "custom".to_string());
    let orca = OrcaLabels::from_process_env().map(orca_labels_to_metadata);

    let resp = send_ai_sandbox_request(
        socket_path,
        &AiSandboxRequest::RegisterSandbox {
            sandbox_id: sandbox_id.clone(),
            agent,
            started_at: crate::host_bridges::now_utc_rfc3339(),
            pid: Some(std::process::id()),
            name: opts.name.clone(),
            workdir: Some(workdir.to_string_lossy().into_owned()),
            orca,
            gshell_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            guest_fingerprint,
            features,
        },
    )?;

    let (upstream_proxy_addr, upstream_proxy_token) = match resp {
        AiSandboxResponse::Registered {
            egress_proxy_addr,
            proxy_token,
        } => (egress_proxy_addr, proxy_token),
        AiSandboxResponse::Error { message } => {
            return Err(format!(
                "penguin-ai-sandbox rejected sandbox registration: {message}"
            ));
        }
        other => {
            return Err(format!(
                "unexpected response from penguin-ai-sandbox RegisterSandbox: {other:?}"
            ));
        }
    };

    let socket_dir = default_runtime_dir().join("sandboxes").join(&sandbox_id);
    let state_dir = default_state_dir();
    let stop_requested = Arc::new(AtomicBool::new(false));
    let listen_tcp = if cfg!(target_os = "macos") {
        Some("127.0.0.1:0".to_string())
    } else {
        None
    };

    let bridges =
        match crate::host_bridges::HostBridges::start(crate::host_bridges::HostBridgesConfig {
            sandbox_id: sandbox_id.clone(),
            hmac_secret: hmac_secret.clone(),
            require_hmac: true,
            listen_tcp,
            socket_dir,
            state_dir,
            base_policy,
            initial_snapshot,
            ai_sandbox_sock: socket_path.to_path_buf(),
            upstream_proxy_addr,
            upstream_proxy_token,
            orca_bot,
            stop_requested: Arc::clone(&stop_requested),
            poll_interval: crate::host_bridges::DEFAULT_POLICY_POLL_INTERVAL,
        }) {
            Ok(b) => b,
            Err(err) => {
                let _ = send_ai_sandbox_request(
                    socket_path,
                    &AiSandboxRequest::UpdateSandboxState {
                        sandbox_id,
                        state: "stopped".to_string(),
                    },
                );
                return Err(err);
            }
        };
    let stop_requested = bridges.stop_requested();
    let ep = bridges.endpoints().clone();

    Ok(ActiveSession {
        sandbox_id,
        egress_uds: ep.egress_uds,
        egress_tcp: ep.egress_tcp,
        mcp_uds: ep.mcp_uds,
        mcp_tcp: ep.mcp_tcp,
        mcp_gateway_uds: ep.mcp_gateway_uds,
        mcp_gateway_tcp: ep.mcp_gateway_tcp,
        git_sign_uds: ep.git_sign_uds,
        git_sign_tcp: ep.git_sign_tcp,
        kube_proxy_uds: ep.kube_proxy_uds,
        kube_proxy_tcp: ep.kube_proxy_tcp,
        kube_seed_dir: ep.kube_seed_dir,
        orca_bot_rpc_uds: ep.orca_bot_rpc_uds,
        orca_bot_rpc_tcp: ep.orca_bot_rpc_tcp,
        orca_bot_mcp_uds: ep.orca_bot_mcp_uds,
        orca_bot_mcp_tcp: ep.orca_bot_mcp_tcp,
        orca_bot_runtime_id: ep.orca_bot_runtime_id,
        git_cred_uds: ep.git_cred_uds,
        git_cred_tcp: ep.git_cred_tcp,
        hmac_secret,
        host_bridges: Some(bridges),
        stop_requested,
        standalone_proxy: None,
        standalone_mcp_bridge: None,
        standalone_mcp_gateway: None,
        standalone_git_sign: None,
        standalone_kube_proxy: None,
        standalone_orca_bot_rpc: None,
        standalone_orca_bot_mcp: None,
        standalone_git_cred: None,
        standalone_dir: None,
        deregistered: false,
    })
}

/// Runs `runsc exec --process <temp-json> [--console-socket <sock>] <sandbox_id>`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_linux_exec(
    runsc_bin: &Path,
    runsc_args: &[String],
    runsc_state: &Path,
    bundle_dir: &Path,
    sandbox_id: &str,
    exec_proc: &serde_json::Value,
    terminal: bool,
    stop_requested: Option<&AtomicBool>,
) -> Result<i32, String> {
    let nonce =
        generate_capability_token().map_err(|e| format!("failed generating exec nonce: {e}"))?;
    let exec_json_path = bundle_dir.join(format!("exec-{}.json", &nonce[..12]));
    let exec_tmp_dir = bundle_dir.join("tmp");
    let _ = fs::create_dir_all(&exec_tmp_dir);
    let encoded = serde_json::to_string_pretty(exec_proc)
        .map_err(|e| format!("failed serializing exec process JSON: {e}"))?;
    fs::write(&exec_json_path, encoded.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", exec_json_path.display()))?;
    let _ = fs::set_permissions(&exec_json_path, fs::Permissions::from_mode(0o600));

    struct FileGuard(PathBuf);
    impl Drop for FileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _exec_guard = FileGuard(exec_json_path.clone());

    let (console_sock_path, console_listener, _console_guard) = if terminal {
        let in_bundle = bundle_dir.join(format!("exec-{}.sock", &nonce[..12]));
        let path = if in_bundle.to_string_lossy().len() < 100 {
            in_bundle
        } else {
            env::temp_dir().join(format!("gs-exec-{}.sock", &nonce[..12]))
        };
        let listener = crate::tty::ConsoleSocketListener::bind(&path)?;
        (Some(path.clone()), Some(listener), Some(FileGuard(path)))
    } else {
        (None, None, None)
    };

    let mut args = runsc_args.to_vec();
    args.push("--root".to_string());
    args.push(runsc_state.to_string_lossy().into_owned());
    args.push("exec".to_string());
    args.push("--process".to_string());
    args.push(exec_json_path.to_string_lossy().into_owned());
    if let Some(ref sock_path) = console_sock_path {
        args.push("--console-socket".to_string());
        args.push(sock_path.to_string_lossy().into_owned());
    }
    args.push(sandbox_id.to_string());

    let mut cmd = Command::new(runsc_bin);
    cmd.args(&args);
    cmd.env("TMPDIR", &exec_tmp_dir);
    #[allow(unsafe_code)] // Query caller euid/egid for rootless userns pre_exec setup.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid != 0 {
        #[allow(unsafe_code)] // Async-signal-safe rootless userns pre_exec setup.
        unsafe {
            cmd.pre_exec(move || crate::userns::enter_rootless_userns_pre_exec(uid, gid));
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning runsc exec: {e}"))?;
    let status = if let Some(ref listener) = console_listener {
        crate::tty::run_pty_session_with_stop(listener, &mut child, stop_requested)?
    } else {
        crate::tty::wait_child_forwarding_signals_with_stop(&mut child, stop_requested)?
    };
    Ok(exit_code_from_status(status))
}

/// Cold-creates and starts a persistent Linux `runsc` container, persists `session.json`,
/// marks `session.deregistered = true` so the daemon keeps proxies alive, and executes
/// the requested command via `runsc exec`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_persistent_create_start_exec(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
    flags: &FeatureFlags,
    opts: &RunOptions,
    session: &mut ActiveSession,
    bundle_dir: &Path,
    session_dir: &Path,
    session_key: &str,
    host_workdir: &Path,
    terminal: bool,
    console_size: Option<(u16, u16)>,
    persist_lock: Option<crate::session::SessionLock>,
    runtime_path_override: Option<&Path>,
    managed_mode: bool,
    start_instant: Instant,
    telemetry: &TelemetryHandle,
) -> Result<i32, String> {
    let plan = compile_linux_runsc(policy, input, flags)?;
    let guest_shim_exec = if input.guest_shim_host.is_some() {
        "/run/gshell/gshell-guest"
    } else {
        "/usr/local/bin/gshell-guest"
    };
    let exec_proc = compile_linux_exec_process(
        policy,
        flags,
        guest_shim_exec,
        &input.workdir_guest,
        &input.command,
        &input.extra_env,
        opts.agent.as_ref(),
        input.host_rootfs_mode,
        terminal,
        console_size,
    )?;

    let runsc_state = bundle_dir.join("runsc-state");
    let pid_file = bundle_dir.join("container.pid");
    let mut create_args = plan.runsc_args.clone();
    create_args.push("--root".to_string());
    create_args.push(runsc_state.to_string_lossy().into_owned());
    create_args.push("create".to_string());
    create_args.push("--pid-file".to_string());
    create_args.push(pid_file.to_string_lossy().into_owned());
    create_args.push("--bundle".to_string());
    create_args.push(bundle_dir.to_string_lossy().into_owned());
    create_args.push(session.sandbox_id.clone());

    let mut start_args = plan.runsc_args.clone();
    start_args.push("--root".to_string());
    start_args.push(runsc_state.to_string_lossy().into_owned());
    start_args.push("start".to_string());
    start_args.push(session.sandbox_id.clone());

    let mut exec_args = plan.runsc_args.clone();
    exec_args.push("--root".to_string());
    exec_args.push(runsc_state.to_string_lossy().into_owned());
    exec_args.push("exec".to_string());
    exec_args.push("--process".to_string());
    exec_args.push("<exec-process.json>".to_string());
    if terminal {
        exec_args.push("--console-socket".to_string());
        exec_args.push("<console.sock>".to_string());
    }
    exec_args.push(session.sandbox_id.clone());

    if opts.dry_run {
        let mut dry_oci = plan.oci_config_json.clone();
        redact_oci_env_for_dry_run(&mut dry_oci);
        let out = json!({
            "mode": "persist_create_and_exec",
            "session_key": session_key,
            "sandbox_id": session.sandbox_id,
            "agent": opts.agent.as_ref().map(|a| a.as_str()),
            "create_args": create_args,
            "start_args": start_args,
            "exec_args": exec_args,
            "exec_process_json": exec_proc,
            "oci_config_json": dry_oci,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| format!("failed serializing dry-run plan: {e}"))?
        );
        session.cleanup();
        return Ok(0);
    }

    let fail_cleanup = |sess: &mut ActiveSession, runsc_bin: Option<&Path>| {
        if let Some(bin) = runsc_bin {
            crate::session::runsc_delete_force(
                bin,
                &plan.runsc_args,
                &runsc_state,
                &sess.sandbox_id,
            );
        }
        sess.cleanup();
        let _ = fs::remove_dir_all(bundle_dir);
    };

    if !input.rootfs_dir.is_dir() {
        fail_cleanup(session, None);
        return Err(format!(
            "guest rootfs directory not found: {}",
            input.rootfs_dir.display()
        ));
    }
    let runsc_bin =
        match resolve_runtime_binary_with_policy("runsc", runtime_path_override, managed_mode) {
            Ok(p) => p,
            Err(err) => {
                fail_cleanup(session, None);
                return Err(err);
            }
        };

    let config_path = bundle_dir.join("config.json");
    let config_json_str = serde_json::to_string_pretty(&plan.oci_config_json)
        .map_err(|e| format!("failed serializing OCI config.json: {e}"))?;
    let mask_empty_path = bundle_dir.join(LINUX_FILE_MASK_NAME);
    let bundle_tmp = bundle_dir.join("tmp");
    if let Err(e) = (|| -> Result<(), String> {
        fs::write(&config_path, config_json_str.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", config_path.display()))?;
        fs::write(&mask_empty_path, b"")
            .map_err(|e| format!("failed writing {}: {e}", mask_empty_path.display()))?;
        fs::set_permissions(&mask_empty_path, fs::Permissions::from_mode(0o444))
            .map_err(|e| format!("failed chmod {}: {e}", mask_empty_path.display()))?;
        fs::create_dir_all(&runsc_state)
            .map_err(|e| format!("failed creating {}: {e}", runsc_state.display()))?;
        fs::set_permissions(&runsc_state, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod {}: {e}", runsc_state.display()))?;
        fs::create_dir_all(&bundle_tmp)
            .map_err(|e| format!("failed creating {}: {e}", bundle_tmp.display()))?;
        fs::set_permissions(&bundle_tmp, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod {}: {e}", bundle_tmp.display()))?;
        crate::userns::probe_rootless_userns()
    })() {
        fail_cleanup(session, None);
        return Err(e);
    }

    let prepared_ll = match prepare_landlock_for_linux_runsc(&plan.landlock_plan) {
        Ok(p) => p,
        Err(e) => {
            fail_cleanup(session, None);
            return Err(e);
        }
    };
    let has_user_bus = env::var_os("XDG_RUNTIME_DIR")
        .map(|d| PathBuf::from(d).join("bus").exists())
        .unwrap_or(false);
    let systemd_run_opt = if !plan.systemd_user_args.is_empty() && has_user_bus {
        find_executable_on_path("systemd-run")
    } else {
        None
    };

    let (mut create_cmd, prepared_ll_opt) = if let Some(systemd_run) = systemd_run_opt {
        let current_exe = match env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                fail_cleanup(session, None);
                return Err(format!("failed resolving current gshell executable: {e}"));
            }
        };
        let mut c = Command::new(systemd_run);
        if !opts.debug && !penguin_sandbox_core::telemetry::env_debug_enabled() {
            c.arg("--quiet");
        }
        c.args(&plan.systemd_user_args);
        c.arg("--");
        c.arg(current_exe);
        c.arg("__exec-runsc");
        if matches!(prepared_ll, PreparedLandlock::Ready(_)) {
            let ll_plan_path = bundle_dir.join("landlock-plan.json");
            let ll_json = serde_json::to_string(&plan.landlock_plan)
                .map_err(|e| format!("failed serializing landlock plan: {e}"))?;
            if let Err(e) = fs::write(&ll_plan_path, ll_json.as_bytes()) {
                fail_cleanup(session, None);
                return Err(format!("failed writing {}: {e}", ll_plan_path.display()));
            }
            let _ = fs::set_permissions(&ll_plan_path, fs::Permissions::from_mode(0o600));
            c.arg("--landlock-plan");
            c.arg(&ll_plan_path);
        }
        drop(prepared_ll);
        c.arg("--");
        c.arg(&runsc_bin);
        c.args(&create_args);
        (c, None)
    } else {
        #[allow(unsafe_code)] // Query caller euid/egid for rootless userns/landlock pre_exec setup.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let ll_fd_opt = match prepared_ll {
            PreparedLandlock::Ready(ref ruleset) => Some(ruleset.raw_fd()),
            PreparedLandlock::Disabled | PreparedLandlock::Skipped => None,
        };
        let mut c = Command::new(&runsc_bin);
        c.args(&create_args);
        if uid != 0 || ll_fd_opt.is_some() {
            #[allow(unsafe_code)] // Async-signal-safe rootless userns and Landlock pre_exec setup.
            unsafe {
                c.pre_exec(move || {
                    if uid != 0 {
                        crate::userns::enter_rootless_userns_pre_exec(uid, gid)?;
                    }
                    if let Some(ll_fd) = ll_fd_opt {
                        enforce_ruleset_fd_pre_exec(ll_fd)?;
                    }
                    Ok(())
                });
            }
        }
        (c, Some(prepared_ll))
    };
    create_cmd.env("TMPDIR", &bundle_tmp);
    let create_status = match create_cmd.status() {
        Ok(s) => s,
        Err(e) => {
            drop(prepared_ll_opt);
            fail_cleanup(session, Some(&runsc_bin));
            return Err(format!("failed spawning runsc create: {e}"));
        }
    };
    drop(prepared_ll_opt);
    if !create_status.success() {
        fail_cleanup(session, Some(&runsc_bin));
        return Err(format!(
            "runsc create failed for persistent session '{session_key}' (exit {:?})",
            create_status.code()
        ));
    }

    let mut start_cmd = Command::new(&runsc_bin);
    start_cmd.args(&start_args);
    start_cmd.env("TMPDIR", &bundle_tmp);
    #[allow(unsafe_code)] // Query caller euid/egid for rootless userns pre_exec setup.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid != 0 {
        #[allow(unsafe_code)] // Async-signal-safe rootless userns pre_exec setup.
        unsafe {
            start_cmd.pre_exec(move || crate::userns::enter_rootless_userns_pre_exec(uid, gid));
        }
    }
    let start_status = match start_cmd.status() {
        Ok(s) => s,
        Err(e) => {
            fail_cleanup(session, Some(&runsc_bin));
            return Err(format!("failed spawning runsc start: {e}"));
        }
    };
    if !start_status.success() {
        fail_cleanup(session, Some(&runsc_bin));
        return Err(format!(
            "runsc start failed for persistent session '{session_key}' (exit {:?})",
            start_status.code()
        ));
    }

    let container_pid = fs::read_to_string(&pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&p| p > 0);

    let boot_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
    telemetry.record_sandbox_start(boot_ms);

    let now_secs = crate::session::unix_time_secs();
    let rec = crate::session::PersistentSessionRecord {
        session_key: session_key.to_string(),
        sandbox_id: session.sandbox_id.clone(),
        agent: opts.agent.as_ref().map(|a| a.as_str().to_string()),
        workdir: host_workdir.to_string_lossy().into_owned(),
        workdir_guest: input.workdir_guest.clone(),
        policy_path: opts.policy_path.to_string_lossy().into_owned(),
        bundle_dir: bundle_dir.to_string_lossy().into_owned(),
        runsc_bin: runsc_bin.to_string_lossy().into_owned(),
        runsc_args: plan.runsc_args.clone(),
        container_pid,
        created_at_secs: now_secs,
        last_exec_secs: now_secs,
        gshell_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        guest_fingerprint: compute_current_guest_fingerprint(),
    };
    if let Err(e) = crate::session::save_session_record(session_dir, &rec) {
        fail_cleanup(session, Some(&runsc_bin));
        return Err(e);
    }

    drop(persist_lock);
    let stop_flag = Arc::clone(&session.stop_requested);
    let res = run_linux_exec(
        &runsc_bin,
        &plan.runsc_args,
        &runsc_state,
        bundle_dir,
        &session.sandbox_id,
        &exec_proc,
        terminal,
        Some(&stop_flag),
    );
    // Host bridges live inside this supervisor process; stop the container before tearing them down.
    crate::session::runsc_delete_force(
        &runsc_bin,
        &plan.runsc_args,
        &runsc_state,
        &session.sandbox_id,
    );
    let _ = fs::remove_dir_all(bundle_dir);
    let _ = fs::remove_file(session_dir.join("session.json"));
    res
}

/// Compiles and either prints (`--dry-run`) or executes the platform sandbox plan.
///
/// Dispatches `compile_linux_runsc` on Linux and `compile_macos_sentrydarwin` on macOS.
#[allow(clippy::too_many_arguments)]
fn run_platform_plan(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
    flags: &FeatureFlags,
    opts: &RunOptions,
    session: &mut ActiveSession,
    bundle_dir: &Path,
    runtime_path_override: Option<&Path>,
    managed_mode: bool,
    start_instant: Instant,
    telemetry: &TelemetryHandle,
) -> Result<i32, String> {
    #[cfg(target_os = "linux")]
    {
        let plan = compile_linux_runsc(policy, input, flags)?;
        if opts.dry_run {
            let git_parent_mode = if !flags.git_parent_mount_enabled() {
                GitParentRepoMount::None
            } else {
                opts.git_parent_repo
                    .unwrap_or(policy.filesystem_policy.git_parent_repo_mount)
            };
            let mut dry_oci = plan.oci_config_json.clone();
            redact_oci_env_for_dry_run(&mut dry_oci);
            let out = json!({
                "platform": "linux",
                "rootfs_mode": if input.host_rootfs_mode { "host" } else { "image" },
                "git_parent_repo_mount": git_parent_mode.as_str(),
                "sandbox_id": session.sandbox_id,
                "agent": opts.agent.as_ref().map(|a| a.as_str()),
                "oci_config_json": dry_oci,
                "runsc_args": plan.runsc_args,
                "systemd_user_args": plan.systemd_user_args,
                "landlock_plan": plan.landlock_plan,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out)
                    .map_err(|e| format!("failed to serialize dry-run plan: {e}"))?
            );
            return Ok(0);
        }

        if !input.rootfs_dir.is_dir() {
            if input.host_rootfs_mode {
                return Err(format!(
                    "host-rootfs skeleton directory not materialized: {}",
                    input.rootfs_dir.display()
                ));
            }
            return Err(format!(
                "guest rootfs directory not found: {} (run `gshell rootfs build` or `scripts/setup-gshell.sh`)",
                opts.rootfs.display()
            ));
        }
        let runsc_bin =
            resolve_runtime_binary_with_policy("runsc", runtime_path_override, managed_mode)?;

        let config_path = bundle_dir.join("config.json");
        let config_json_str = serde_json::to_string_pretty(&plan.oci_config_json)
            .map_err(|e| format!("failed to serialize OCI config.json: {e}"))?;
        fs::write(&config_path, config_json_str.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", config_path.display()))?;

        let mask_empty_path = bundle_dir.join(LINUX_FILE_MASK_NAME);
        fs::write(&mask_empty_path, b"")
            .map_err(|e| format!("failed to write {}: {e}", mask_empty_path.display()))?;
        fs::set_permissions(&mask_empty_path, fs::Permissions::from_mode(0o444))
            .map_err(|e| format!("failed to chmod {}: {e}", mask_empty_path.display()))?;

        let runsc_root = bundle_dir.join("runsc-state");
        fs::create_dir_all(&runsc_root)
            .map_err(|e| format!("failed to create {}: {e}", runsc_root.display()))?;
        let _ = fs::set_permissions(&runsc_root, fs::Permissions::from_mode(0o700));

        let bundle_tmp = bundle_dir.join("tmp");
        fs::create_dir_all(&bundle_tmp)
            .map_err(|e| format!("failed to create {}: {e}", bundle_tmp.display()))?;
        let _ = fs::set_permissions(&bundle_tmp, fs::Permissions::from_mode(0o700));

        crate::userns::probe_rootless_userns()?;

        struct TempSockGuard(Option<PathBuf>);
        impl Drop for TempSockGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let (console_sock_path, console_listener, _console_sock_guard) = if input.terminal {
            let in_bundle = bundle_dir.join("console.sock");
            let (path, external) = if in_bundle.to_string_lossy().len() < 100 {
                (in_bundle, false)
            } else {
                (
                    env::temp_dir().join(format!("gs-tty-{}.sock", session.sandbox_id)),
                    true,
                )
            };
            let listener = crate::tty::ConsoleSocketListener::bind(&path)?;
            let guard = TempSockGuard(if external { Some(path.clone()) } else { None });
            (Some(path), Some(listener), guard)
        } else {
            (None, None, TempSockGuard(None))
        };

        let mut full_runsc_args = plan.runsc_args.clone();
        full_runsc_args.push("--root".to_string());
        full_runsc_args.push(runsc_root.to_string_lossy().into_owned());
        full_runsc_args.push("run".to_string());
        full_runsc_args.push("--bundle".to_string());
        full_runsc_args.push(bundle_dir.to_string_lossy().into_owned());
        if let Some(ref sock_path) = console_sock_path {
            full_runsc_args.push("--console-socket".to_string());
            full_runsc_args.push(sock_path.to_string_lossy().into_owned());
        }
        full_runsc_args.push(session.sandbox_id.clone());

        let has_user_bus = env::var_os("XDG_RUNTIME_DIR")
            .map(|d| PathBuf::from(d).join("bus").exists())
            .unwrap_or(false);
        let systemd_run_opt = if !plan.systemd_user_args.is_empty() && has_user_bus {
            find_executable_on_path("systemd-run")
        } else {
            None
        };

        let prepared_ll = prepare_landlock_for_linux_runsc(&plan.landlock_plan)?;
        let (mut cmd, prepared_ll_opt) = if let Some(systemd_run) = systemd_run_opt {
            let current_exe = env::current_exe()
                .map_err(|e| format!("failed to resolve current gshell executable: {e}"))?;
            let mut c = Command::new(systemd_run);
            if !opts.debug && !penguin_sandbox_core::telemetry::env_debug_enabled() {
                c.arg("--quiet");
            }
            c.args(&plan.systemd_user_args);
            c.arg("--");
            c.arg(current_exe);
            c.arg("__exec-runsc");
            if matches!(prepared_ll, PreparedLandlock::Ready(_)) {
                let ll_plan_path = bundle_dir.join("landlock-plan.json");
                let ll_json = serde_json::to_string(&plan.landlock_plan)
                    .map_err(|e| format!("failed to serialize landlock plan: {e}"))?;
                fs::write(&ll_plan_path, ll_json.as_bytes())
                    .map_err(|e| format!("failed to write {}: {e}", ll_plan_path.display()))?;
                let _ = fs::set_permissions(&ll_plan_path, fs::Permissions::from_mode(0o600));
                c.arg("--landlock-plan");
                c.arg(&ll_plan_path);
            }
            drop(prepared_ll);
            c.arg("--");
            c.arg(&runsc_bin);
            c.args(&full_runsc_args);
            (c, None)
        } else {
            #[allow(unsafe_code)]
            // Query caller euid/egid for rootless userns/landlock pre_exec setup.
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let ll_fd_opt = match prepared_ll {
                PreparedLandlock::Ready(ref ruleset) => Some(ruleset.raw_fd()),
                PreparedLandlock::Disabled | PreparedLandlock::Skipped => None,
            };
            let mut c = Command::new(&runsc_bin);
            c.args(&full_runsc_args);
            if uid != 0 || ll_fd_opt.is_some() {
                #[allow(unsafe_code)]
                // Async-signal-safe rootless userns and Landlock pre_exec setup.
                unsafe {
                    c.pre_exec(move || {
                        if uid != 0 {
                            crate::userns::enter_rootless_userns_pre_exec(uid, gid)?;
                        }
                        if let Some(ll_fd) = ll_fd_opt {
                            enforce_ruleset_fd_pre_exec(ll_fd)?;
                        }
                        Ok(())
                    });
                }
            }
            (c, Some(prepared_ll))
        };
        cmd.env("TMPDIR", &bundle_tmp);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn runsc sandbox: {e}"))?;
        drop(prepared_ll_opt);

        let boot_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
        telemetry.record_sandbox_start(boot_ms);

        let stop_flag = Arc::clone(&session.stop_requested);
        let status = if let Some(ref listener) = console_listener {
            crate::tty::run_pty_session_with_stop(listener, &mut child, Some(&stop_flag))?
        } else {
            crate::tty::wait_child_forwarding_signals_with_stop(&mut child, Some(&stop_flag))?
        };
        Ok(exit_code_from_status(status))
    }

    #[cfg(target_os = "macos")]
    {
        let plan = compile_macos_sentrydarwin(policy, input, flags)?;
        if opts.dry_run {
            let git_parent_mode = if !flags.git_parent_mount_enabled() {
                GitParentRepoMount::None
            } else {
                opts.git_parent_repo
                    .unwrap_or(policy.filesystem_policy.git_parent_repo_mount)
            };
            let out = json!({
                "platform": "macos",
                "rootfs_mode": "image",
                "git_parent_repo_mount": git_parent_mode.as_str(),
                "sandbox_id": session.sandbox_id,
                "agent": opts.agent.as_ref().map(|a| a.as_str()),
                "sentrydarwin_args": plan.sentrydarwin_args,
                "seatbelt_profile": plan.seatbelt_profile,
                "guest_args": plan.guest_args,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out)
                    .map_err(|e| format!("failed to serialize dry-run plan: {e}"))?
            );
            return Ok(0);
        }

        let sentry_bin = resolve_runtime_binary_with_policy(
            "sentrydarwin",
            runtime_path_override,
            managed_mode,
        )?;
        let sandbox_exec = find_executable_on_path("sandbox-exec")
            .ok_or_else(|| "macOS `sandbox-exec` not found on PATH".to_string())?;

        let bundle_tmp = bundle_dir.join("tmp");
        fs::create_dir_all(&bundle_tmp)
            .map_err(|e| format!("failed to create {}: {e}", bundle_tmp.display()))?;
        let _ = fs::set_permissions(&bundle_tmp, fs::Permissions::from_mode(0o700));

        let mut cmd = if !plan.seatbelt_profile.is_empty() {
            let mut c = Command::new(sandbox_exec);
            c.arg("-p").arg(&plan.seatbelt_profile).arg(&sentry_bin);
            c
        } else {
            Command::new(&sentry_bin)
        };
        cmd.env_clear();
        for kv in &plan.guest_env {
            if let Some((k, v)) = kv.split_once('=') {
                cmd.env(k, v);
            }
        }
        cmd.env("TMPDIR", &bundle_tmp);
        cmd.args(&plan.sentrydarwin_args);
        cmd.arg("--");
        cmd.args(&plan.guest_args);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn sentrydarwin sandbox: {e}"))?;

        let boot_ms = start_instant.elapsed().as_secs_f64() * 1000.0;
        telemetry.record_sandbox_start(boot_ms);

        let stop_flag = Arc::clone(&session.stop_requested);
        let status =
            crate::tty::wait_child_forwarding_signals_with_stop(&mut child, Some(&stop_flag))?;
        Ok(exit_code_from_status(status))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (
            policy,
            input,
            flags,
            opts,
            session,
            bundle_dir,
            runtime_path_override,
            managed_mode,
            start_instant,
            telemetry,
        );
        Err("gshell run is only supported on Linux (runsc) and macOS (sentrydarwin)".to_string())
    }
}

/// Translates a child `ExitStatus` into a standard Unix shell exit code.
///
/// Maps signal terminations to `128 + signal` when `code()` is `None`.
fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

#[cfg(test)]
mod rustup_home_env_tests {
    use super::{rustup_home_already_set, rustup_home_default};

    #[test]
    fn test_rustup_home_default_host_bound_unless_already_set() {
        assert_eq!(
            rustup_home_default(Some("/home/penguin/.rustup"), false).as_deref(),
            Some("/home/penguin/.rustup")
        );
        // Policy, pass-through, or CLI already defines RUSTUP_HOME: that value wins.
        assert_eq!(
            rustup_home_default(Some("/home/penguin/.rustup"), true),
            None
        );
        // No bound ~/.rustup means nothing is defaulted.
        assert_eq!(rustup_home_default(None, false), None);
    }

    #[test]
    fn test_rustup_home_pass_through_counts_only_when_host_has_it() {
        // Listed in pass_through but unset on the host: build_sanitized_env copies nothing,
        // so the guest still needs the default.
        assert!(!rustup_home_already_set(false, true, false, false));
        // Listed and set on the host: the guest gets the host value, so the default is skipped.
        assert!(rustup_home_already_set(false, true, true, false));
        // Policy env.set and CLI extra_env always count.
        assert!(rustup_home_already_set(true, false, false, false));
        assert!(rustup_home_already_set(false, false, false, true));
        assert!(!rustup_home_already_set(false, false, false, false));
    }

    #[test]
    fn test_rustup_home_default_never_sets_cargo_home_or_root_path() {
        let v = rustup_home_default(Some("/home/penguin/.rustup"), false).expect("value");
        assert_ne!(v, "/root/.rustup");
        assert_eq!(v, "/home/penguin/.rustup");
    }
}

#[cfg(test)]
mod daemon_start_tests {
    use super::*;

    #[test]
    fn detect_orca_bot_session_context_gates_standard_vs_bot_sessions() {
        let base = env::temp_dir().join(format!("gshell-bot-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let hermes_sessions = base.join("hermes").join("orca-sessions");
        fs::create_dir_all(&hermes_sessions).expect("mkdir");
        fs::write(
            hermes_sessions.join("bot-chat-1.json"),
            r#"{"orcaBot":"1"}"#,
        )
        .expect("write bot session");
        fs::write(
            hermes_sessions.join("std-chat-1.json"),
            r#"{"orcaBot":"0"}"#,
        )
        .expect("write std session");

        let lookup_from = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(pk, _)| *pk == k)
                    .map(|(_, pv)| (*pv).to_string())
            }
        };

        // Standard session returns None.
        assert!(
            detect_orca_bot_session_context_with_lookup(
                false,
                &base,
                Some(&base),
                lookup_from(&[("ORCA_CLI_COMMAND", "/opt/Orca/resources/bin/orca-ide")]),
            )
            .is_none()
        );

        // Direct bot run via ORCA_BOT_TOOLS_TOKEN returns Some with token kept host-only.
        let direct = detect_orca_bot_session_context_with_lookup(
            false,
            &base,
            Some(&base),
            lookup_from(&[
                ("ORCA_BOT_TOOLS_TOKEN", "bot-tok-xyz"),
                ("ORCA_AGENT_SESSION_ID", "sess-7"),
                ("ORCA_WORKSPACE_ID", "ws-2"),
            ]),
        )
        .expect("direct bot detected");
        assert_eq!(direct.bot_tools_token.as_deref(), Some("bot-tok-xyz"));
        assert_eq!(direct.agent_session_id.as_deref(), Some("sess-7"));
        assert_eq!(direct.workspace_id.as_deref(), Some("ws-2"));

        // Shared-process Hermes session with orcaBot: "1" returns Some.
        let hermes_home = base.join("hermes").to_string_lossy().into_owned();
        let shared =
            detect_orca_bot_session_context_with_lookup(false, &base, Some(&base), |k| match k {
                "HERMES_HOME" => Some(hermes_home.clone()),
                "HERMES_SESSION_ID" => Some("bot-chat-1".to_string()),
                _ => None,
            })
            .expect("shared-process bot detected");
        assert_eq!(shared.workdir, base.to_string_lossy());

        // Shared-process Hermes session with orcaBot: "0" returns None.
        assert!(
            detect_orca_bot_session_context_with_lookup(false, &base, Some(&base), |k| match k {
                "HERMES_HOME" => Some(hermes_home.clone()),
                "HERMES_SESSION_ID" => Some("std-chat-1".to_string()),
                _ => None,
            },)
            .is_none()
        );

        let _ = fs::remove_dir_all(&base);
    }
}

fn is_safe_session_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.contains('/')
        && !raw.contains('\\')
        && !raw.contains("..")
        && !raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

fn session_file_marks_orca_bot(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    match doc.get("orcaBot") {
        Some(serde_json::Value::Bool(true)) => true,
        Some(serde_json::Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn detect_orca_bot_session_context_with_lookup<F>(
    explicit_flag: bool,
    workdir: &Path,
    host_home: Option<&Path>,
    lookup: F,
) -> Option<OrcaBotSessionContext>
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |k: &str| lookup(k).filter(|v| !v.trim().is_empty());
    let bot_tools_token = non_empty("ORCA_BOT_TOOLS_TOKEN");

    let mut is_bot = explicit_flag || bot_tools_token.is_some();
    if !is_bot {
        let hermes_base = non_empty("HERMES_HOME")
            .map(PathBuf::from)
            .or_else(|| host_home.map(|h| h.join(".hermes")));
        if let Some(base) = hermes_base {
            for key in ["HERMES_SESSION_ID", "HERMES_SESSION_CHAT_ID"] {
                if let Some(sid) = non_empty(key)
                    && is_safe_session_id(&sid)
                    && session_file_marks_orca_bot(
                        &base.join("orca-sessions").join(format!("{sid}.json")),
                    )
                {
                    is_bot = true;
                    break;
                }
            }
        }
    }
    if !is_bot {
        let agy_base = non_empty("ANTIGRAVITY_APP_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| host_home.map(|h| h.join(".gemini").join("antigravity-cli")));
        if let Some(base) = agy_base
            && let Some(sid) = non_empty("ANTIGRAVITY_CONVERSATION_ID")
            && is_safe_session_id(&sid)
            && session_file_marks_orca_bot(&base.join("orca-sessions").join(format!("{sid}.json")))
        {
            is_bot = true;
        }
    }
    if !is_bot {
        return None;
    }

    let user_data_path = non_empty("ORCA_USER_DATA_PATH").unwrap_or_else(|| {
        if let Some(home) = host_home {
            #[cfg(target_os = "macos")]
            {
                let mac_dir = home
                    .join("Library")
                    .join("Application Support")
                    .join("orca");
                if mac_dir.is_dir() {
                    return mac_dir.to_string_lossy().into_owned();
                }
            }
            home.join(".config")
                .join("orca")
                .to_string_lossy()
                .into_owned()
        } else {
            "/tmp/orca".to_string()
        }
    });
    let explicit_cli = non_empty("ORCA_CLI_COMMAND");
    let real_cli_path =
        find_host_orca_cli(explicit_cli.as_deref(), Some(Path::new(&user_data_path)))
            .map(|p| p.to_string_lossy().into_owned())
            .or(explicit_cli);

    Some(OrcaBotSessionContext {
        user_data_path,
        real_cli_path,
        workdir: workdir.to_string_lossy().into_owned(),
        workspace_id: non_empty("ORCA_WORKSPACE_ID"),
        agent_session_id: non_empty("ORCA_AGENT_SESSION_ID"),
        bot_tools_token,
        mcp_token: non_empty("ORCA_MCP_TOKEN"),
        session_tool_token: non_empty("ORCA_AGENT_SESSION_TOOL_TOKEN"),
        runtime_source_id: non_empty("ORCA_RUNTIME_SOURCE_ID"),
        runtime_source_incarnation: non_empty("ORCA_RUNTIME_SOURCE_INCARNATION"),
        runtime_source_profile_path: non_empty("ORCA_RUNTIME_SOURCE_PROFILE_PATH"),
    })
}

/// Detects whether the current invocation belongs to an Orca bot session.
///
/// Activates only for explicit `--orca-bot`, non-empty `ORCA_BOT_TOOLS_TOKEN`,
/// or shared-process `orca-sessions/<id>.json` files containing `orcaBot: "1" | true`.
pub(crate) fn detect_orca_bot_session_context(
    opts: &RunOptions,
    workdir: &Path,
    host_home: Option<&Path>,
) -> Option<OrcaBotSessionContext> {
    detect_orca_bot_session_context_with_lookup(opts.orca_bot, workdir, host_home, |k| {
        env::var(k).ok()
    })
}
