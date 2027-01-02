//! Runtime execution plan compilation for Linux `runsc` and macOS `sentrydarwin`.
//!
//! Compiles an OpenShell [`PolicyManifest`] plus sandbox launch metadata into
//! OCI 1.0.2 `config.json` + `runsc`/`systemd-run` flags + host Landlock plan on
//! Linux, or tmpfs-root `sentrydarwin` CLI arguments + filesystem-confined
//! Seatbelt profile on macOS.

use crate::agent::{AgentKind, GUEST_AGENT_BIN_DIR, GUEST_AGENT_MOUNT_DIR};
use crate::flags::FeatureFlags;
use crate::landlock::LandlockPlan;
use crate::policy::{PolicyManifest, is_normalized_absolute_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Host-to-guest bind mount entry compiled into OCI mounts or `sentrydarwin --mount`.
///
/// Supports both read-only system/config mounts and read-write workdir binds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostBindMount {
    /// Absolute path on the host filesystem.
    pub host_path: PathBuf,
    /// Target absolute mount path inside the guest sandbox.
    pub guest_path: String,
    /// Whether the bind mount is read-only (`ro`) or read-write (`rw`).
    pub read_only: bool,
}

/// Complete input specification required to compile a platform sandbox plan.
///
/// Passed to [`compile_linux_runsc`] or [`compile_macos_sentrydarwin`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxCompileInput {
    /// Unique sandbox instance identifier.
    pub sandbox_id: String,
    /// Unpacked Linux rootfs directory on the host.
    pub rootfs_dir: PathBuf,
    /// OCI bundle directory where `config.json` is materialized on Linux.
    pub bundle_dir: PathBuf,
    /// Working directory path inside the guest container.
    pub workdir_guest: String,
    /// Target command argv to run inside the sandbox.
    pub command: Vec<String>,
    /// Additional caller-provided environment overrides.
    pub extra_env: BTreeMap<String, String>,
    /// Host bind mounts exposed inside the guest.
    pub host_binds: Vec<HostBindMount>,
    /// Optional host Unix domain socket path for Linux egress proxy bridging.
    pub egress_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for macOS `sentrydarwin` proxy bridging.
    pub macos_proxy_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for Linux host-side MCP bridging.
    #[serde(default)]
    pub mcp_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for macOS host-side MCP bridging.
    #[serde(default)]
    pub macos_mcp_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for the multiplexed MCP gateway (Linux).
    #[serde(default)]
    pub mcp_gateway_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the multiplexed MCP gateway (macOS).
    #[serde(default)]
    pub macos_mcp_gateway_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for the git-sign proxy (Linux).
    #[serde(default)]
    pub git_sign_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the git-sign proxy (macOS).
    #[serde(default)]
    pub macos_git_sign_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for the Kubernetes API proxy (Linux).
    #[serde(default)]
    pub kube_proxy_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the Kubernetes API proxy (macOS).
    #[serde(default)]
    pub macos_kube_proxy_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for the Orca bot RPC proxy (Linux, bot sessions only).
    #[serde(default)]
    pub orca_bot_rpc_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the Orca bot RPC proxy (macOS, bot sessions only).
    #[serde(default)]
    pub macos_orca_bot_rpc_addr: Option<SocketAddr>,
    /// Optional host Unix domain socket path for the Orca bot MCP bridge (Linux, bot sessions only).
    #[serde(default)]
    pub orca_bot_mcp_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the Orca bot MCP bridge (macOS, bot sessions only).
    #[serde(default)]
    pub macos_orca_bot_mcp_addr: Option<SocketAddr>,
    /// Initial Orca `runtimeId` advertised inside the bot sandbox.
    #[serde(default)]
    pub orca_bot_runtime_id: Option<String>,
    /// Resolved host Orca CLI executable passed to guest trampoline for non-MCP commands.
    #[serde(default)]
    pub orca_bot_real_cli: Option<String>,
    /// Optional host Unix domain socket path for the git credential proxy (Linux).
    #[serde(default)]
    pub git_cred_uds_host: Option<PathBuf>,
    /// Optional host TCP socket address for the git credential proxy (macOS).
    #[serde(default)]
    pub macos_git_cred_addr: Option<SocketAddr>,
    /// Guest loopback TCP port listened on by `gshell-guest`.
    pub guest_proxy_port: u16,
    /// Per-sandbox 256-bit HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Additional runtime-derived guest deny masks (such as `.git/hooks`).
    #[serde(default)]
    pub extra_deny_paths: Vec<String>,
    /// Optional parent directory containing `runsc` or `sentrydarwin`.
    #[serde(default)]
    pub runtime_bin_dir: Option<PathBuf>,
    /// Optional caller `$HOME` directory used to confine macOS Seatbelt reads.
    #[serde(default)]
    pub host_home_dir: Option<PathBuf>,
    /// Host `$XDG_RUNTIME_DIR/bus` path allowed when `systemd-run --user` is active.
    #[serde(default)]
    pub systemd_bus_path: Option<PathBuf>,
    /// Active coding agent identity when launched with `--agent`.
    #[serde(default)]
    pub active_agent: Option<AgentKind>,
    /// Enables zero-overlay host-proxied Linux rootfs mode (`--overlay2=none`, `root.readonly: true`).
    #[serde(default)]
    pub host_rootfs_mode: bool,
    /// Host path to `gshell-guest` bind-mounted read-only at `/run/gshell/gshell-guest`.
    #[serde(default)]
    pub guest_shim_host: Option<PathBuf>,
    /// Allocates an interactive OCI pseudo-terminal (`process.terminal: true`) on Linux.
    #[serde(default)]
    pub terminal: bool,
    /// Optional initial `(width, height)` (`(cols, rows)`) emitted as OCI `process.consoleSize`.
    #[serde(default)]
    pub console_size: Option<(u16, u16)>,
    /// Launches PID-1 `gshell-guest --persist-init` headlessly for reusable `runsc exec` sessions.
    #[serde(default)]
    pub persist_init: bool,
}

/// Compiled Linux gVisor `runsc` execution plan.
///
/// Bundles the OCI 1.0.2 `config.json` payload alongside `runsc`,
/// `systemd-run --user --scope`, and host-side Landlock confinement plans.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxRunscPlan {
    /// OCI Runtime Spec 1.0.2 `config.json` document.
    pub oci_config_json: Value,
    /// Command-line flags passed to `runsc`.
    pub runsc_args: Vec<String>,
    /// Command-line arguments passed to `systemd-run` for resource enforcement.
    pub systemd_user_args: Vec<String>,
    /// Host-side Landlock allowlist applied around `runsc` via `pre_exec`.
    pub landlock_plan: LandlockPlan,
}

/// Compiled macOS `sentrydarwin` execution plan.
///
/// Uses `sentrydarwin` tmpfs-root mode (without `--rootfs`) paired with an
/// optional Seatbelt profile confining outbound network and host filesystem access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacosSentryPlan {
    /// Command-line flags passed to `sentrydarwin`.
    pub sentrydarwin_args: Vec<String>,
    /// Rendered Apple Seatbelt (`.sb`) profile string (empty if disabled by flag).
    pub seatbelt_profile: String,
    /// Sanitized guest environment variables (`KEY=VAL`) using TCP upstream endpoints.
    #[serde(default)]
    pub guest_env: Vec<String>,
    /// Command argv passed after `--` (wrapped in `gshell-guest` when present in rootfs).
    #[serde(default)]
    pub guest_args: Vec<String>,
}

/// Filename of the empty read-only regular file created in `bundle_dir` to mask files on Linux.
pub const LINUX_FILE_MASK_NAME: &str = ".gshell-mask-empty";

/// Standard top-level Linux rootfs directories mounted read-only on macOS.
const MACOS_ROOTFS_RO_DIRS: &[&str] = &["usr", "bin", "sbin", "lib", "lib64", "etc", "opt", "var"];

/// Standard OCI read-only kernel paths applied alongside policy `read_only` entries.
const OCI_DEFAULT_READONLY_PATHS: &[&str] = &[
    "/proc/asound",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Standard OCI masked kernel paths applied alongside policy and runtime deny entries.
const OCI_DEFAULT_MASKED_PATHS: &[&str] = &[
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/sys/firmware",
];

/// Returns the deduplicated, sorted union of policy and extra runtime deny paths.
fn effective_deny_paths(policy: &PolicyManifest, input: &SandboxCompileInput) -> Vec<String> {
    let mut set = BTreeSet::new();
    for p in &policy.filesystem_policy.deny {
        set.insert(p.clone());
    }
    for p in &input.extra_deny_paths {
        set.insert(p.clone());
    }
    set.into_iter().collect()
}

/// Returns `true` when `path` equals `prefix` or lies beneath it on a segment boundary.
fn path_is_same_or_child(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if prefix == "/" {
        return path.starts_with('/');
    }
    path.strip_prefix(prefix)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

/// Sorts bind mounts so parent guest paths always precede nested child mounts.
fn sort_host_binds(binds: &[HostBindMount]) -> Vec<HostBindMount> {
    let mut sorted = binds.to_vec();
    sorted.sort_by(|a, b| {
        let depth_a = a.guest_path.split('/').filter(|s| !s.is_empty()).count();
        let depth_b = b.guest_path.split('/').filter(|s| !s.is_empty()).count();
        depth_a
            .cmp(&depth_b)
            .then_with(|| a.guest_path.cmp(&b.guest_path))
    });
    sorted
}

/// Maps a guest absolute path to its host backing path using the longest matching bind.
///
/// Falls back to `rootfs_dir` when no bind mount covers `guest_path`.
fn resolve_guest_path_on_host(
    guest_path: &str,
    sorted_binds: &[HostBindMount],
    rootfs_dir: &Path,
) -> PathBuf {
    for bind in sorted_binds.iter().rev() {
        if guest_path == bind.guest_path {
            return bind.host_path.clone();
        }
        if let Some(rest) = guest_path.strip_prefix(&bind.guest_path)
            && let Some(rel) = rest.strip_prefix('/')
        {
            return bind.host_path.join(rel);
        }
    }
    rootfs_dir.join(guest_path.trim_start_matches('/'))
}

/// Escapes a string literal for inclusion inside a macOS Seatbelt SBPL profile.
///
/// Rejects NUL, CR, and LF characters so untrusted paths cannot inject rules.
fn escape_sbpl_str(s: &str) -> Result<String, String> {
    if s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!(
            "Seatbelt path contains forbidden control character: {s:?}"
        ));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Returns `path` plus its macOS `/private` symlink alias when applicable.
///
/// Deduplicates results while preserving deterministic ordering.
fn sbpl_path_variants(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    let raw = path.to_string_lossy();
    let alt = if raw == "/tmp"
        || raw.starts_with("/tmp/")
        || raw == "/var"
        || raw.starts_with("/var/")
        || raw == "/etc"
        || raw.starts_with("/etc/")
    {
        Some(PathBuf::from(format!("/private{raw}")))
    } else if let Some(stripped) = raw.strip_prefix("/private") {
        if stripped == "/tmp"
            || stripped.starts_with("/tmp/")
            || stripped == "/var"
            || stripped.starts_with("/var/")
            || stripped == "/etc"
            || stripped.starts_with("/etc/")
        {
            Some(PathBuf::from(stripped))
        } else {
            None
        }
    } else {
        None
    };
    if let Some(candidate) = alt
        && !out.contains(&candidate)
    {
        out.push(candidate);
    }
    out
}

/// Builds the sanitized guest environment vector from policy, compile input, and flags.
///
/// Emits UDS upstream vars on Linux (`use_tcp_transport == false`) and TCP upstream
/// vars on macOS (`use_tcp_transport == true`) so `gshell-guest` never sees both.
fn build_sanitized_env(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
    flags: &FeatureFlags,
    use_tcp_transport: bool,
) -> Vec<String> {
    let mut env_map = BTreeMap::new();

    for key in &policy.env.pass_through {
        if let Ok(val) = std::env::var(key) {
            env_map.insert(key.clone(), val);
        }
    }
    for (k, v) in &policy.env.set {
        env_map.insert(k.clone(), v.clone());
    }
    for (k, v) in &input.extra_env {
        env_map.insert(k.clone(), v.clone());
    }

    let path_val = env_map.entry("PATH".to_string()).or_insert_with(|| {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
    });
    let has_agent_mount = (!input.host_rootfs_mode && input.active_agent.is_some())
        || input
            .host_binds
            .iter()
            .any(|b| b.guest_path == GUEST_AGENT_MOUNT_DIR);
    let agent_prefix = format!("{GUEST_AGENT_BIN_DIR}:");
    if has_agent_mount && !path_val.starts_with(&agent_prefix) {
        *path_val = format!("{agent_prefix}{path_val}");
    }
    if let Some(ref agent) = input.active_agent {
        env_map.insert("GSHELL_AGENT".to_string(), agent.as_str().to_string());
    }
    if input.terminal && !env_map.contains_key("TERM") {
        env_map.insert("TERM".to_string(), "xterm-256color".to_string());
    }
    let proxy_url = format!("http://127.0.0.1:{}", input.guest_proxy_port);
    env_map.insert("GSHELL_SANDBOX_ID".to_string(), input.sandbox_id.clone());
    env_map.insert("GSHELL_HMAC_SECRET".to_string(), input.hmac_secret.clone());
    env_map.insert(
        "GSHELL_PROXY_PORT".to_string(),
        input.guest_proxy_port.to_string(),
    );
    env_map.insert("GSHELL_SANDBOX".to_string(), "1".to_string());
    let shared_sock_dir = input
        .egress_uds_host
        .as_deref()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty());

    let resolve_guest_uds = |host_opt: &Option<PathBuf>, fallback_name: &str| -> String {
        if let (Some(host), Some(sock_dir)) = (host_opt.as_deref(), shared_sock_dir)
            && host.parent() == Some(sock_dir)
            && let Some(name) = host.file_name().and_then(|n| n.to_str())
        {
            return format!("/run/gshell/sock/{name}");
        }
        format!("/run/gshell/{fallback_name}")
    };

    if use_tcp_transport {
        if let Some(proxy_addr) = input.macos_proxy_addr {
            env_map.insert("GSHELL_UPSTREAM_TCP".to_string(), proxy_addr.to_string());
        }
        if let Some(mcp_addr) = input.macos_mcp_addr {
            env_map.insert("GSHELL_MCP_UPSTREAM_TCP".to_string(), mcp_addr.to_string());
        }
        if let Some(gw_addr) = input.macos_mcp_gateway_addr {
            env_map.insert(
                "GSHELL_MCP_GATEWAY_UPSTREAM_TCP".to_string(),
                gw_addr.to_string(),
            );
        }
        if let Some(gs_addr) = input.macos_git_sign_addr {
            env_map.insert(
                "GSHELL_GIT_SIGN_UPSTREAM_TCP".to_string(),
                gs_addr.to_string(),
            );
        }
        if let Some(kp_addr) = input.macos_kube_proxy_addr {
            env_map.insert("GSHELL_KUBE_UPSTREAM_TCP".to_string(), kp_addr.to_string());
        }
        if let Some(rpc_addr) = input.macos_orca_bot_rpc_addr {
            env_map.insert(
                "GSHELL_ORCA_BOT_RPC_UPSTREAM_TCP".to_string(),
                rpc_addr.to_string(),
            );
        }
        if let Some(mcp_addr) = input.macos_orca_bot_mcp_addr {
            env_map.insert(
                "GSHELL_ORCA_BOT_MCP_UPSTREAM_TCP".to_string(),
                mcp_addr.to_string(),
            );
        }
        if let Some(gc_addr) = input.macos_git_cred_addr {
            env_map.insert(
                "GSHELL_GIT_CRED_UPSTREAM_TCP".to_string(),
                gc_addr.to_string(),
            );
        }
    } else {
        env_map.insert(
            "GSHELL_UPSTREAM_UDS".to_string(),
            resolve_guest_uds(&input.egress_uds_host, "egress.sock"),
        );
        if input.mcp_uds_host.is_some() {
            env_map.insert(
                "GSHELL_MCP_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.mcp_uds_host, "mcp.sock"),
            );
        }
        if input.mcp_gateway_uds_host.is_some() {
            env_map.insert(
                "GSHELL_MCP_GATEWAY_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.mcp_gateway_uds_host, "mcp-gateway.sock"),
            );
        }
        if input.git_sign_uds_host.is_some() {
            env_map.insert(
                "GSHELL_GIT_SIGN_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.git_sign_uds_host, "git-sign.sock"),
            );
        }
        if input.kube_proxy_uds_host.is_some() {
            env_map.insert(
                "GSHELL_KUBE_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.kube_proxy_uds_host, "kube.sock"),
            );
        }
        if input.orca_bot_rpc_uds_host.is_some() {
            env_map.insert(
                "GSHELL_ORCA_BOT_RPC_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.orca_bot_rpc_uds_host, "orca-bot-rpc.sock"),
            );
        }
        if input.orca_bot_mcp_uds_host.is_some() {
            env_map.insert(
                "GSHELL_ORCA_BOT_MCP_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.orca_bot_mcp_uds_host, "orca-bot-mcp.sock"),
            );
        }
        if input.git_cred_uds_host.is_some() {
            env_map.insert(
                "GSHELL_GIT_CRED_UPSTREAM_UDS".to_string(),
                resolve_guest_uds(&input.git_cred_uds_host, "git-cred.sock"),
            );
        }
    }
    if let Some(ref rt_id) = input.orca_bot_runtime_id {
        env_map.insert("GSHELL_ORCA_BOT_RUNTIME_ID".to_string(), rt_id.clone());
    }
    if let Some(ref cli) = input.orca_bot_real_cli {
        env_map.insert("GSHELL_ORCA_REAL_CLI".to_string(), cli.clone());
    }
    env_map.insert("HTTP_PROXY".to_string(), proxy_url.clone());
    env_map.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
    env_map.insert("ALL_PROXY".to_string(), proxy_url);
    let allow_userns = policy.gvisor.allow_userns && flags.guest_userns_enabled();
    env_map.insert(
        "GSHELL_ALLOW_USERNS".to_string(),
        if allow_userns { "1" } else { "0" }.to_string(),
    );
    env_map.insert(
        "NO_PROXY".to_string(),
        "localhost,127.0.0.1,::1".to_string(),
    );

    let mut local_forward_ports: BTreeSet<u16> = BTreeSet::new();
    for rule in policy.network_policies.values() {
        for ep in &rule.endpoints {
            if !ep.allow_private || ep.port == 0 || ep.port == input.guest_proxy_port {
                continue;
            }
            let h = ep.host.trim().trim_end_matches('.').to_ascii_lowercase();
            if h == "127.0.0.1" || h == "localhost" {
                local_forward_ports.insert(ep.port);
            }
        }
    }
    if !local_forward_ports.is_empty() {
        let csv = local_forward_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        env_map.insert("GSHELL_LOCAL_FORWARDS".to_string(), csv);
    }

    env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// Validates compile inputs shared across Linux and macOS targets.
fn validate_compile_inputs(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
) -> Result<(), String> {
    policy.validate().map_err(|errs| errs.join("; "))?;
    if input.sandbox_id.trim().is_empty() {
        return Err("sandbox_id must not be empty".to_string());
    }
    if input.command.is_empty() {
        return Err("sandbox command must not be empty".to_string());
    }
    if !is_normalized_absolute_path(&input.workdir_guest) {
        return Err(format!(
            "workdir_guest '{}' must be a normalized absolute path",
            input.workdir_guest
        ));
    }

    let mut seen_guests = BTreeSet::new();
    for bind in &input.host_binds {
        if !is_normalized_absolute_path(&bind.guest_path) || bind.guest_path == "/" {
            return Err(format!(
                "bind guest_path '{}' must be a normalized absolute path other than '/'",
                bind.guest_path
            ));
        }
        if !seen_guests.insert(bind.guest_path.clone()) {
            return Err(format!(
                "duplicate bind mount destination '{}'",
                bind.guest_path
            ));
        }
        for deny in &policy.filesystem_policy.deny {
            if path_is_same_or_child(&bind.guest_path, deny) {
                return Err(format!(
                    "bind mount destination '{}' conflicts with denied path '{deny}'",
                    bind.guest_path
                ));
            }
        }
    }

    for deny_path in effective_deny_paths(policy, input) {
        if !is_normalized_absolute_path(&deny_path) || deny_path == "/" {
            return Err(format!(
                "deny path '{deny_path}' must be a normalized absolute path other than '/'"
            ));
        }
    }
    Ok(())
}

/// Compiles a Linux gVisor `runsc` OCI 1.0.2 specification, runtime flags, and Landlock plan.
///
/// Sorts host binds parent-first, applies post-bind `deny` masks (directory
/// `0000` tmpfs or empty read-only `noexec` file bind; skips symlinks and
/// children beneath masked directories while retaining them in `maskedPaths`),
/// emits OCI `readonlyPaths` and `maskedPaths`, honors `read_only_root`, passes
/// `--rootless`, `--landlock=<enabled|disabled>`, explicit `--directfs=<bool>`,
/// `GSHELL_ALLOW_USERNS`, and builds the host-side [`LandlockPlan`].
pub fn compile_linux_runsc(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
    flags: &FeatureFlags,
) -> Result<LinuxRunscPlan, String> {
    validate_compile_inputs(policy, input)?;

    let sorted_binds = sort_host_binds(&input.host_binds);
    let effective_deny = effective_deny_paths(policy, input);
    let has_sandbox_bind = sorted_binds.iter().any(|b| b.guest_path == "/sandbox");
    let has_root_bind = sorted_binds.iter().any(|b| b.guest_path == "/root");
    let root_readonly = input.host_rootfs_mode
        || policy.filesystem_policy.read_only_root
        || policy.gvisor.overlay == "none";

    let mut mounts = vec![
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc"
        }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/dev/pts",
            "type": "devpts",
            "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
        }),
        json!({
            "destination": "/tmp",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=1777"]
        }),
        json!({
            "destination": "/run",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=755"]
        }),
        json!({
            "destination": "/var/tmp",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=1777"]
        }),
    ];

    if !has_sandbox_bind {
        mounts.push(json!({
            "destination": "/sandbox",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=755"]
        }));
    }

    if root_readonly && !has_root_bind {
        mounts.push(json!({
            "destination": "/root",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "nodev", "mode=755"]
        }));
    }

    for bind in &sorted_binds {
        let mode_opt = if bind.read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": bind.guest_path,
            "type": "bind",
            "source": bind.host_path.to_string_lossy(),
            "options": ["rbind", mode_opt, "nosuid", "nodev"]
        }));
    }

    // Bind-mount the per-sandbox socket directory rather than individual socket
    // files so a gshelld restart can unlink and re-bind sockets at the same
    // paths without stranding running containers on unlinked inodes.
    let shared_sock_dir = input
        .egress_uds_host
        .as_deref()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty());
    if let Some(sock_dir) = shared_sock_dir {
        mounts.push(json!({
            "destination": "/run/gshell/sock",
            "type": "bind",
            "source": sock_dir.to_string_lossy(),
            "options": ["rbind", "rw", "nosuid", "nodev"]
        }));
    }

    let push_fallback_uds_mount =
        |mounts: &mut Vec<Value>, host_opt: &Option<PathBuf>, dest: &str| {
            if let Some(uds_path) = host_opt {
                if shared_sock_dir.is_some() && uds_path.parent() == shared_sock_dir {
                    return;
                }
                mounts.push(json!({
                    "destination": dest,
                    "type": "bind",
                    "source": uds_path.to_string_lossy(),
                    "options": ["rbind", "rw"]
                }));
            }
        };

    push_fallback_uds_mount(
        &mut mounts,
        &input.egress_uds_host,
        "/run/gshell/egress.sock",
    );
    push_fallback_uds_mount(&mut mounts, &input.mcp_uds_host, "/run/gshell/mcp.sock");
    push_fallback_uds_mount(
        &mut mounts,
        &input.mcp_gateway_uds_host,
        "/run/gshell/mcp-gateway.sock",
    );
    push_fallback_uds_mount(
        &mut mounts,
        &input.git_sign_uds_host,
        "/run/gshell/git-sign.sock",
    );
    push_fallback_uds_mount(
        &mut mounts,
        &input.kube_proxy_uds_host,
        "/run/gshell/kube.sock",
    );
    push_fallback_uds_mount(
        &mut mounts,
        &input.orca_bot_rpc_uds_host,
        "/run/gshell/orca-bot-rpc.sock",
    );
    push_fallback_uds_mount(
        &mut mounts,
        &input.orca_bot_mcp_uds_host,
        "/run/gshell/orca-bot-mcp.sock",
    );
    push_fallback_uds_mount(
        &mut mounts,
        &input.git_cred_uds_host,
        "/run/gshell/git-cred.sock",
    );

    if let Some(host_shim) = &input.guest_shim_host {
        mounts.push(json!({
            "destination": "/run/gshell/gshell-guest",
            "type": "bind",
            "source": host_shim.to_string_lossy(),
            "options": ["rbind", "ro", "nosuid", "nodev"]
        }));
    }

    // Apply deny masks after all host_binds so nested secrets/hooks stay masked.
    // Because `effective_deny` is sorted, parent directories always precede children.
    let file_mask_src = input.bundle_dir.join(LINUX_FILE_MASK_NAME);
    let mut masked_dirs: Vec<&str> = Vec::new();
    for deny_path in &effective_deny {
        if masked_dirs
            .iter()
            .any(|dir| path_is_same_or_child(deny_path, dir))
        {
            continue;
        }
        let backing = resolve_guest_path_on_host(deny_path, &sorted_binds, &input.rootfs_dir);
        match std::fs::symlink_metadata(&backing) {
            Ok(meta) if meta.file_type().is_dir() => {
                mounts.push(json!({
                    "destination": deny_path,
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["ro", "nosuid", "nodev", "noexec", "mode=0000", "size=0"]
                }));
                masked_dirs.push(deny_path.as_str());
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                // Avoid OCI bind mounts over symlinks (e.g., npm's /usr/local/bin/<agent>);
                // keep the path in linux.maskedPaths while its target dir is masked with 0000 tmpfs.
            }
            Ok(_) => {
                mounts.push(json!({
                    "destination": deny_path,
                    "type": "bind",
                    "source": file_mask_src.to_string_lossy(),
                    "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]
                }));
            }
            Err(_) => {
                // Skip mount creation when absent on host to avoid phantom dirs inside rw binds;
                // the path remains listed under linux.maskedPaths.
            }
        }
    }

    let (guest_shim_present, guest_shim_exec) = if input.guest_shim_host.is_some() {
        (true, "/run/gshell/gshell-guest")
    } else if input.rootfs_dir.join("usr/local/bin/gshell-guest").exists() {
        (true, "/usr/local/bin/gshell-guest")
    } else {
        (false, "")
    };
    if input.persist_init && !guest_shim_present {
        return Err("persistent sessions require gshell-guest".to_string());
    }
    let process_args: Vec<String> = if input.persist_init {
        vec![guest_shim_exec.to_string(), "--persist-init".to_string()]
    } else if guest_shim_present {
        let mut args = vec![
            guest_shim_exec.to_string(),
            "--workdir".to_string(),
            input.workdir_guest.clone(),
            "--".to_string(),
        ];
        args.extend(input.command.iter().cloned());
        args
    } else {
        input.command.clone()
    };

    let mut readonly_paths: BTreeSet<String> = OCI_DEFAULT_READONLY_PATHS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for p in &policy.filesystem_policy.read_only {
        readonly_paths.insert(p.clone());
    }

    let mut masked_paths: BTreeSet<String> = OCI_DEFAULT_MASKED_PATHS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for p in &effective_deny {
        masked_paths.insert(p.clone());
    }

    let allow_userns = policy.gvisor.allow_userns && flags.guest_userns_enabled();
    let env = build_sanitized_env(policy, input, flags, false);
    let empty_caps: Vec<String> = Vec::new();
    // gVisor's verifyRootUserMapping (matching Linux verify_root_map) requires
    // CAP_SETFCAP on PID-1 gshell-guest to map parent UID 0 -> child UID 1000
    // inside the Sentry-virtual userns. Child execve at non-zero UID 1000 with
    // empty inheritable/ambient caps and noNewPrivileges clears all child caps.
    let init_caps: Vec<String> = if guest_shim_present && allow_userns {
        vec!["CAP_SETFCAP".to_string()]
    } else {
        Vec::new()
    };
    let namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "network" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
    ];

    let effective_terminal = if input.persist_init {
        false
    } else {
        input.terminal
    };
    let mut oci_config_json = json!({
        "ociVersion": "1.0.2",
        "root": {
            "path": input.rootfs_dir.to_string_lossy(),
            "readonly": root_readonly
        },
        "hostname": input.sandbox_id,
        "mounts": mounts,
        "process": {
            "terminal": effective_terminal,
            "user": { "uid": 0, "gid": 0 },
            "args": process_args,
            "env": env,
            "cwd": input.workdir_guest,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": init_caps,
                "effective": init_caps,
                "inheritable": empty_caps,
                "permitted": init_caps,
                "ambient": empty_caps
            },
            "rlimits": [{
                "type": "RLIMIT_NOFILE",
                "hard": policy.resources.nofile,
                "soft": policy.resources.nofile
            }]
        },
        "linux": {
            "namespaces": namespaces,
            "readonlyPaths": readonly_paths.into_iter().collect::<Vec<_>>(),
            "maskedPaths": masked_paths.into_iter().collect::<Vec<_>>(),
            "resources": {
                "pids": {
                    "limit": policy.resources.pids_max
                },
                "memory": {
                    "limit": policy.resources.mem_mib.saturating_mul(1024 * 1024)
                }
            }
        }
    });
    if effective_terminal
        && let Some((width, height)) = input.console_size
        && width > 0
        && height > 0
        && let Some(proc_obj) = oci_config_json
            .get_mut("process")
            .and_then(Value::as_object_mut)
    {
        proc_obj.insert(
            "consoleSize".to_string(),
            json!({
                "height": height,
                "width": width,
            }),
        );
    }

    let overlay_arg = if root_readonly {
        "--overlay2=none".to_string()
    } else {
        format!("--overlay2=root:{}", policy.gvisor.overlay)
    };
    let guest_landlock = policy.gvisor.guest_landlock && flags.guest_landlock_enabled();
    let runsc_args = vec![
        "--rootless".to_string(),
        format!("--platform={}", policy.gvisor.linux_platform),
        "--network=none".to_string(),
        overlay_arg,
        "--host-uds=open".to_string(),
        "--ignore-cgroups".to_string(),
        format!(
            "--landlock={}",
            if guest_landlock {
                "enabled"
            } else {
                "disabled"
            }
        ),
        format!("--directfs={}", policy.gvisor.directfs),
    ];

    let systemd_user_args = vec![
        "--user".to_string(),
        "--scope".to_string(),
        "-p".to_string(),
        format!("MemoryMax={}M", policy.resources.mem_mib),
        "-p".to_string(),
        format!("CPUQuota={}%", policy.resources.cpus.saturating_mul(100)),
        "-p".to_string(),
        format!("TasksMax={}", policy.resources.pids_max),
    ];

    let landlock_plan =
        LandlockPlan::for_linux_runsc(policy, input, flags, input.systemd_bus_path.as_deref());

    Ok(LinuxRunscPlan {
        oci_config_json,
        runsc_args,
        systemd_user_args,
        landlock_plan,
    })
}

/// Compiles an OCI `process.json` specification for `runsc exec --process <path>`.
///
/// Strips `GSHELL_HMAC_SECRET` and all host upstream UDS/TCP pointers so credentials
/// never enter exec JSON files, while granting `CAP_SETFCAP` solely to `gshell-guest
/// --exec-child` so the nested unprivileged userns drop can execute cleanly.
#[allow(clippy::too_many_arguments)]
pub fn compile_linux_exec_process(
    policy: &PolicyManifest,
    flags: &FeatureFlags,
    guest_shim_exec: &str,
    workdir_guest: &str,
    command: &[String],
    extra_env: &BTreeMap<String, String>,
    active_agent: Option<&AgentKind>,
    host_rootfs_mode: bool,
    terminal: bool,
    console_size: Option<(u16, u16)>,
) -> Result<Value, String> {
    if command.is_empty() {
        return Err("exec command must not be empty".to_string());
    }
    if !is_normalized_absolute_path(workdir_guest) {
        return Err(format!(
            "exec workdir_guest '{workdir_guest}' must be a normalized absolute path"
        ));
    }

    const STRIPPED_KEYS: &[&str] = &[
        "GSHELL_HMAC_SECRET",
        "GSHELL_UPSTREAM_UDS",
        "GSHELL_UPSTREAM_TCP",
        "GSHELL_MCP_UPSTREAM_UDS",
        "GSHELL_MCP_UPSTREAM_TCP",
        "GSHELL_MCP_GATEWAY_UPSTREAM_UDS",
        "GSHELL_MCP_GATEWAY_UPSTREAM_TCP",
        "GSHELL_GIT_SIGN_UPSTREAM_UDS",
        "GSHELL_GIT_SIGN_UPSTREAM_TCP",
        "GSHELL_KUBE_UPSTREAM_UDS",
        "GSHELL_KUBE_UPSTREAM_TCP",
        "GSHELL_ORCA_BOT_RPC_UPSTREAM_UDS",
        "GSHELL_ORCA_BOT_RPC_UPSTREAM_TCP",
        "GSHELL_ORCA_BOT_MCP_UPSTREAM_UDS",
        "GSHELL_ORCA_BOT_MCP_UPSTREAM_TCP",
        "GSHELL_ORCA_BOT_RUNTIME_ID",
        "GSHELL_ORCA_REAL_CLI",
        "GSHELL_GIT_CRED_UPSTREAM_UDS",
        "GSHELL_GIT_CRED_UPSTREAM_TCP",
        "GSHELL_LOCAL_FORWARDS",
    ];

    let mut env_map = BTreeMap::new();
    for key in &policy.env.pass_through {
        if let Ok(val) = std::env::var(key) {
            env_map.insert(key.clone(), val);
        }
    }
    for (k, v) in &policy.env.set {
        env_map.insert(k.clone(), v.clone());
    }
    for (k, v) in extra_env {
        env_map.insert(k.clone(), v.clone());
    }
    for key in STRIPPED_KEYS {
        env_map.remove(*key);
    }

    let path_val = env_map.entry("PATH".to_string()).or_insert_with(|| {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
    });
    let agent_prefix = format!("{GUEST_AGENT_BIN_DIR}:");
    if !host_rootfs_mode && active_agent.is_some() && !path_val.starts_with(&agent_prefix) {
        *path_val = format!("{agent_prefix}{path_val}");
    }
    if let Some(agent) = active_agent {
        env_map.insert("GSHELL_AGENT".to_string(), agent.as_str().to_string());
    }
    if terminal && !env_map.contains_key("TERM") {
        env_map.insert("TERM".to_string(), "xterm-256color".to_string());
    }

    let env: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let mut args = vec![
        guest_shim_exec.to_string(),
        "--exec-child".to_string(),
        "--workdir".to_string(),
        workdir_guest.to_string(),
        "--".to_string(),
    ];
    args.extend(command.iter().cloned());

    let allow_userns = policy.gvisor.allow_userns && flags.guest_userns_enabled();
    let empty_caps: Vec<String> = Vec::new();
    let init_caps: Vec<String> = if allow_userns {
        vec!["CAP_SETFCAP".to_string()]
    } else {
        Vec::new()
    };

    let mut proc_obj = json!({
        "terminal": terminal,
        "user": { "uid": 0, "gid": 0 },
        "args": args,
        "env": env,
        "cwd": workdir_guest,
        "noNewPrivileges": true,
        "capabilities": {
            "bounding": init_caps,
            "effective": init_caps,
            "inheritable": empty_caps,
            "permitted": init_caps,
            "ambient": empty_caps
        },
        "rlimits": [{
            "type": "RLIMIT_NOFILE",
            "hard": policy.resources.nofile,
            "soft": policy.resources.nofile
        }]
    });
    if terminal
        && let Some((width, height)) = console_size
        && width > 0
        && height > 0
        && let Some(obj) = proc_obj.as_object_mut()
    {
        obj.insert(
            "consoleSize".to_string(),
            json!({
                "height": height,
                "width": width,
            }),
        );
    }
    Ok(proc_obj)
}

/// Appends `(allow|deny <op> (subpath "<variant>"))` lines for all macOS path variants.
fn push_sbpl_subpath_rules(sb: &mut String, action_op: &str, path: &Path) -> Result<(), String> {
    for variant in sbpl_path_variants(path) {
        let escaped = escape_sbpl_str(&variant.to_string_lossy())?;
        sb.push_str(&format!("({action_op} (subpath \"{escaped}\"))\n"));
    }
    Ok(())
}

/// Compiles a macOS `sentrydarwin` tmpfs-root launch plan and Seatbelt profile.
///
/// Never emits `--rootfs`; mounts standard rootfs subdirectories read-only,
/// sorts host binds parent-first, enables `--net=proxy` when configured, and
/// emits a Seatbelt profile confining network, host writes, home reads, RO binds,
/// and mapped `deny` paths.
pub fn compile_macos_sentrydarwin(
    policy: &PolicyManifest,
    input: &SandboxCompileInput,
    flags: &FeatureFlags,
) -> Result<MacosSentryPlan, String> {
    validate_compile_inputs(policy, input)?;

    let sorted_binds = sort_host_binds(&input.host_binds);
    let effective_deny = effective_deny_paths(policy, input);

    let mut args = vec![
        "--cwd=false".to_string(),
        "--nix-store=".to_string(),
        format!("--cpus={}", policy.resources.cpus),
    ];
    if policy.gvisor.directfs {
        args.push("--directfs".to_string());
    }
    if !policy.network_policies.is_empty() && input.macos_proxy_addr.is_some() {
        args.push("--net=proxy".to_string());
    }

    let rootfs_exists = input.rootfs_dir.exists();
    for dir in MACOS_ROOTFS_RO_DIRS {
        let host_sub = input.rootfs_dir.join(dir);
        if !rootfs_exists || host_sub.exists() {
            args.push("--mount".to_string());
            args.push(format!("{}:/{dir}:ro", host_sub.display()));
        }
    }

    for bind in &sorted_binds {
        let mode = if bind.read_only { "ro" } else { "rw" };
        args.push("--mount".to_string());
        args.push(format!(
            "{}:{}:{mode}",
            bind.host_path.display(),
            bind.guest_path
        ));
    }

    let seatbelt_profile = if flags.seatbelt_enabled() {
        let mut sb = String::from("(version 1)\n(allow default)\n");

        // 1. Network confinement.
        sb.push_str("(deny network-outbound)\n");
        sb.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
        if let Some(addr) = input.macos_proxy_addr {
            let escaped_addr = escape_sbpl_str(&addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_addr}\"))\n"
            ));
        }
        if let Some(mcp_addr) = input.macos_mcp_addr {
            let escaped_mcp = escape_sbpl_str(&mcp_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_mcp}\"))\n"
            ));
        }
        if let Some(gw_addr) = input.macos_mcp_gateway_addr {
            let escaped_gw = escape_sbpl_str(&gw_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_gw}\"))\n"
            ));
        }
        if let Some(gs_addr) = input.macos_git_sign_addr {
            let escaped_gs = escape_sbpl_str(&gs_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_gs}\"))\n"
            ));
        }
        if let Some(kp_addr) = input.macos_kube_proxy_addr {
            let escaped_kp = escape_sbpl_str(&kp_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_kp}\"))\n"
            ));
        }
        if let Some(rpc_addr) = input.macos_orca_bot_rpc_addr {
            let escaped_rpc = escape_sbpl_str(&rpc_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_rpc}\"))\n"
            ));
        }
        if let Some(mcp_addr) = input.macos_orca_bot_mcp_addr {
            let escaped_mcp = escape_sbpl_str(&mcp_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_mcp}\"))\n"
            ));
        }
        if let Some(gc_addr) = input.macos_git_cred_addr {
            let escaped_gc = escape_sbpl_str(&gc_addr.to_string())?;
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"{escaped_gc}\"))\n"
            ));
        }

        // 2. Host write confinement.
        sb.push_str("(deny file-write*)\n");
        for dev_literal in [
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/dtracehelper",
            "/dev/tty",
            "/dev/ptmx",
        ] {
            sb.push_str(&format!(
                "(allow file-write* (literal \"{dev_literal}\"))\n"
            ));
        }
        sb.push_str("(allow file-write* (subpath \"/dev/pts\"))\n");
        push_sbpl_subpath_rules(&mut sb, "allow file-write*", &input.bundle_dir)?;
        for bind in &sorted_binds {
            if !bind.read_only {
                push_sbpl_subpath_rules(&mut sb, "allow file-write*", &bind.host_path)?;
            }
        }

        // 3. Home read confinement.
        let home_root = input
            .host_home_dir
            .as_deref()
            .unwrap_or_else(|| Path::new("/Users"));
        push_sbpl_subpath_rules(&mut sb, "deny file-read-data", home_root)?;
        push_sbpl_subpath_rules(&mut sb, "allow file-read-data", &input.rootfs_dir)?;
        push_sbpl_subpath_rules(&mut sb, "allow file-read-data", &input.bundle_dir)?;
        if let Some(ref bin_dir) = input.runtime_bin_dir {
            push_sbpl_subpath_rules(&mut sb, "allow file-read-data", bin_dir)?;
        }
        for bind in &sorted_binds {
            push_sbpl_subpath_rules(&mut sb, "allow file-read-data", &bind.host_path)?;
        }

        // 4. Final explicit denies (last-match precedence in SBPL).
        push_sbpl_subpath_rules(&mut sb, "deny file-write*", &input.rootfs_dir)?;
        for bind in &sorted_binds {
            if bind.read_only {
                push_sbpl_subpath_rules(&mut sb, "deny file-write*", &bind.host_path)?;
            }
        }
        for deny_path in &effective_deny {
            let backing = resolve_guest_path_on_host(deny_path, &sorted_binds, &input.rootfs_dir);
            push_sbpl_subpath_rules(&mut sb, "deny file-read* file-write*", &backing)?;
        }
        sb
    } else {
        tracing::warn!(
            sandbox_id = %input.sandbox_id,
            "macOS Seatbelt profile disabled via feature flag"
        );
        String::new()
    };

    let guest_env = build_sanitized_env(policy, input, flags, true);
    let guest_args = if input.rootfs_dir.join("usr/local/bin/gshell-guest").exists() {
        let mut wrapped = vec![
            "/usr/local/bin/gshell-guest".to_string(),
            "--workdir".to_string(),
            input.workdir_guest.clone(),
            "--".to_string(),
        ];
        wrapped.extend(input.command.iter().cloned());
        wrapped
    } else {
        input.command.clone()
    };

    Ok(MacosSentryPlan {
        sentrydarwin_args: args,
        seatbelt_profile,
        guest_env,
        guest_args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};

    fn base_input(rootfs: PathBuf) -> SandboxCompileInput {
        let mut extra = BTreeMap::new();
        extra.insert("CUSTOM_KEY".to_string(), "custom_val".to_string());
        SandboxCompileInput {
            sandbox_id: "sb-test-1".to_string(),
            rootfs_dir: rootfs.clone(),
            bundle_dir: rootfs.join("bundle"),
            workdir_guest: "/workspace/project".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo hi".to_string(),
            ],
            extra_env: extra,
            host_binds: vec![HostBindMount {
                host_path: PathBuf::from("/tmp/proj"),
                guest_path: "/workspace/project".to_string(),
                read_only: false,
            }],
            egress_uds_host: Some(PathBuf::from("/tmp/gshell-egress.sock")),
            macos_proxy_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128)),
            mcp_uds_host: None,
            macos_mcp_addr: None,
            mcp_gateway_uds_host: None,
            macos_mcp_gateway_addr: None,
            git_sign_uds_host: None,
            macos_git_sign_addr: None,
            kube_proxy_uds_host: None,
            macos_kube_proxy_addr: None,
            orca_bot_rpc_uds_host: None,
            macos_orca_bot_rpc_addr: None,
            orca_bot_mcp_uds_host: None,
            macos_orca_bot_mcp_addr: None,
            orca_bot_runtime_id: None,
            orca_bot_real_cli: None,
            git_cred_uds_host: None,
            macos_git_cred_addr: None,
            guest_proxy_port: 18080,
            hmac_secret: "secret123".to_string(),
            extra_deny_paths: Vec::new(),
            runtime_bin_dir: Some(PathBuf::from("/home/u/.local/bin")),
            host_home_dir: Some(PathBuf::from("/home/u")),
            systemd_bus_path: None,
            active_agent: None,
            host_rootfs_mode: false,
            guest_shim_host: None,
            terminal: false,
            console_size: None,
            persist_init: false,
        }
    }

    #[test]
    fn test_compile_linux_runsc_env_sanitization_and_guest_shim() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-compile-test-{}",
            generate_capability_token().expect("rand")
        ));
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/local/bin")).expect("mkdir");
        fs::create_dir_all(rootfs.join("etc")).expect("mkdir etc");
        fs::write(rootfs.join("etc/shadow"), b"root:*").expect("write shadow");

        let mut policy = PolicyManifest::default();
        policy
            .filesystem_policy
            .deny
            .push("/etc/shadow".to_string());
        policy.filesystem_policy.read_only.push("/usr".to_string());
        policy.env.pass_through.push("PATH".to_string());
        policy
            .env
            .set
            .insert("LANG".to_string(), "C.UTF-8".to_string());

        let flags = FeatureFlags::default();
        let input = base_input(rootfs.clone());
        let plan_no_shim = compile_linux_runsc(&policy, &input, &flags).expect("compile no shim");
        assert_eq!(plan_no_shim.oci_config_json["ociVersion"], "1.0.2");
        assert_eq!(plan_no_shim.oci_config_json["root"]["readonly"], false);
        assert_eq!(
            plan_no_shim.oci_config_json["process"]["args"],
            json!(["/bin/sh", "-c", "echo hi"])
        );
        assert!(
            plan_no_shim
                .runsc_args
                .contains(&"--network=none".to_string())
        );
        assert!(
            plan_no_shim
                .runsc_args
                .contains(&"--overlay2=root:memory".to_string())
        );
        assert!(
            plan_no_shim
                .runsc_args
                .contains(&"--host-uds=open".to_string())
        );
        assert!(plan_no_shim.runsc_args.contains(&"--rootless".to_string()));
        assert!(
            plan_no_shim
                .runsc_args
                .contains(&"--landlock=enabled".to_string())
        );
        assert!(
            plan_no_shim
                .runsc_args
                .contains(&"--directfs=false".to_string())
        );
        assert_eq!(
            plan_no_shim.systemd_user_args,
            vec![
                "--user",
                "--scope",
                "-p",
                "MemoryMax=4096M",
                "-p",
                "CPUQuota=400%",
                "-p",
                "TasksMax=1024"
            ]
        );

        let ro_paths = plan_no_shim.oci_config_json["linux"]["readonlyPaths"]
            .as_array()
            .expect("readonlyPaths array");
        assert!(ro_paths.iter().any(|v| v == "/usr"));
        assert!(ro_paths.iter().any(|v| v == "/proc/sys"));

        let masked = plan_no_shim.oci_config_json["linux"]["maskedPaths"]
            .as_array()
            .expect("maskedPaths array");
        assert!(masked.iter().any(|v| v == "/etc/shadow"));
        assert!(masked.iter().any(|v| v == "/proc/kcore"));

        let env_arr = plan_no_shim.oci_config_json["process"]["env"]
            .as_array()
            .expect("env array");
        assert!(env_arr.iter().any(|v| v == "GSHELL_SANDBOX_ID=sb-test-1"));
        assert!(env_arr.iter().any(|v| v == "GSHELL_SANDBOX=1"));
        assert!(
            env_arr
                .iter()
                .any(|v| v == "GSHELL_UPSTREAM_UDS=/run/gshell/sock/gshell-egress.sock")
        );
        assert!(
            !env_arr
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("GSHELL_MCP_UPSTREAM_"))
        );
        assert!(
            env_arr
                .iter()
                .any(|v| v == "HTTPS_PROXY=http://127.0.0.1:18080")
        );
        assert!(env_arr.iter().any(|v| v == "GSHELL_ALLOW_USERNS=1"));
        assert!(env_arr.iter().any(|v| v == "LANG=C.UTF-8"));
        assert!(
            !env_arr
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("HOME="))
        );
        let no_shim_caps = &plan_no_shim.oci_config_json["process"]["capabilities"];
        for set_name in [
            "bounding",
            "effective",
            "inheritable",
            "permitted",
            "ambient",
        ] {
            assert_eq!(
                no_shim_caps[set_name],
                json!([]),
                "no-shim {set_name} caps must be empty"
            );
        }

        // Policy toggles and kill-switch flags disable guest Landlock and userns cleanly.
        let mut policy_off = policy.clone();
        policy_off.gvisor.guest_landlock = false;
        policy_off.gvisor.allow_userns = false;
        let plan_policy_off =
            compile_linux_runsc(&policy_off, &input, &flags).expect("compile policy off");
        assert!(
            plan_policy_off
                .runsc_args
                .contains(&"--landlock=disabled".to_string())
        );
        assert!(
            plan_policy_off.oci_config_json["process"]["env"]
                .as_array()
                .expect("env array")
                .iter()
                .any(|v| v == "GSHELL_ALLOW_USERNS=0")
        );

        let mut flags_off = FeatureFlags::default();
        flags_off
            .flags
            .insert("gshell.disable-guest-landlock".to_string(), true);
        flags_off
            .flags
            .insert("gshell.disable-guest-userns".to_string(), true);
        let plan_flags_off =
            compile_linux_runsc(&policy, &input, &flags_off).expect("compile flags off");
        assert!(
            plan_flags_off
                .runsc_args
                .contains(&"--landlock=disabled".to_string())
        );
        assert!(
            plan_flags_off.oci_config_json["process"]["env"]
                .as_array()
                .expect("env array")
                .iter()
                .any(|v| v == "GSHELL_ALLOW_USERNS=0")
        );

        // When gshell-guest exists inside rootfs, process.args wraps command and
        // grants minimal CAP_SETFCAP to PID-1 gshell-guest while userns is enabled.
        fs::write(rootfs.join("usr/local/bin/gshell-guest"), b"elf").expect("write shim");
        let mut mcp_input = input.clone();
        mcp_input.mcp_uds_host = Some(PathBuf::from("/tmp/gshell-mcp.sock"));
        let plan_with_shim =
            compile_linux_runsc(&policy, &mcp_input, &flags).expect("compile with shim");
        assert!(
            plan_with_shim.oci_config_json["process"]["env"]
                .as_array()
                .expect("env array")
                .iter()
                .any(|v| v == "GSHELL_MCP_UPSTREAM_UDS=/run/gshell/sock/gshell-mcp.sock")
        );
        assert!(
            plan_with_shim.oci_config_json["mounts"]
                .as_array()
                .expect("mounts array")
                .iter()
                .any(|m| m["destination"] == "/run/gshell/sock" && m["source"] == "/tmp")
        );
        assert_eq!(
            plan_with_shim.oci_config_json["process"]["args"],
            json!([
                "/usr/local/bin/gshell-guest",
                "--workdir",
                "/workspace/project",
                "--",
                "/bin/sh",
                "-c",
                "echo hi"
            ])
        );
        let shim_caps = &plan_with_shim.oci_config_json["process"]["capabilities"];
        assert_eq!(shim_caps["bounding"], json!(["CAP_SETFCAP"]));
        assert_eq!(shim_caps["effective"], json!(["CAP_SETFCAP"]));
        assert_eq!(shim_caps["permitted"], json!(["CAP_SETFCAP"]));
        assert_eq!(shim_caps["inheritable"], json!([]));
        assert_eq!(shim_caps["ambient"], json!([]));

        let plan_shim_policy_off =
            compile_linux_runsc(&policy_off, &input, &flags).expect("compile shim policy off");
        let plan_shim_flags_off =
            compile_linux_runsc(&policy, &input, &flags_off).expect("compile shim flags off");
        for (label, p) in [
            ("shim+policy_off", &plan_shim_policy_off),
            ("shim+flags_off", &plan_shim_flags_off),
        ] {
            let caps = &p.oci_config_json["process"]["capabilities"];
            for set_name in [
                "bounding",
                "effective",
                "inheritable",
                "permitted",
                "ambient",
            ] {
                assert_eq!(
                    caps[set_name],
                    json!([]),
                    "{label} {set_name} caps must be empty"
                );
            }
        }

        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_compile_linux_mount_order_post_bind_masks_and_readonly_root() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-compile-hardening-{}",
            generate_capability_token().expect("rand")
        ));
        let rootfs = tmp.join("rootfs");
        let ws = tmp.join("ws");
        let hooks = ws.join(".git/hooks");
        let nested_ro = tmp.join("docs");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");
        fs::create_dir_all(&hooks).expect("mkdir hooks");
        fs::create_dir_all(&nested_ro).expect("mkdir docs");
        fs::write(ws.join(".env"), b"SECRET=1").expect("write .env");
        fs::write(hooks.join("pre-commit"), b"#!/bin/sh\n").expect("write pre-commit hook");
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            "../lib/node_modules/@openai/codex/bin/codex.js",
            ws.join("codex-link"),
        )
        .expect("write symlink");

        let mut policy = PolicyManifest::default();
        policy.filesystem_policy.read_only_root = true;
        policy.gvisor.directfs = true;
        policy
            .filesystem_policy
            .deny
            .push("/workspace/.env".to_string());
        policy
            .filesystem_policy
            .deny
            .push("/workspace/.git/hooks/pre-commit".to_string());
        policy
            .filesystem_policy
            .deny
            .push("/workspace/codex-link".to_string());
        policy
            .filesystem_policy
            .deny
            .push("/workspace/missing-secret".to_string());

        let mut input = base_input(rootfs);
        input.workdir_guest = "/workspace".to_string();
        // Deliberately pass child mount before parent mount.
        input.host_binds = vec![
            HostBindMount {
                host_path: nested_ro,
                guest_path: "/workspace/docs".to_string(),
                read_only: true,
            },
            HostBindMount {
                host_path: ws,
                guest_path: "/workspace".to_string(),
                read_only: false,
            },
        ];
        input.extra_deny_paths = vec!["/workspace/.git/hooks".to_string()];

        let plan =
            compile_linux_runsc(&policy, &input, &FeatureFlags::default()).expect("compile plan");
        assert_eq!(plan.oci_config_json["root"]["readonly"], true);
        assert!(plan.runsc_args.contains(&"--overlay2=none".to_string()));
        assert!(plan.runsc_args.contains(&"--rootless".to_string()));
        assert!(plan.runsc_args.contains(&"--directfs=true".to_string()));

        let mounts = plan.oci_config_json["mounts"].as_array().expect("mounts");
        let pos = |dest: &str| mounts.iter().position(|m| m["destination"] == dest);
        let ws_idx = pos("/workspace").expect("ws mount");
        let docs_idx = pos("/workspace/docs").expect("docs mount");
        let hooks_idx = pos("/workspace/.git/hooks").expect("hooks mask");
        let env_idx = pos("/workspace/.env").expect("env mask");
        let expected_mask = input.bundle_dir.join(LINUX_FILE_MASK_NAME);
        assert!(ws_idx < docs_idx, "parent bind must precede child bind");
        assert!(ws_idx < hooks_idx, "dir deny mask must follow parent bind");
        assert!(ws_idx < env_idx, "file deny mask must follow parent bind");
        assert_eq!(mounts[hooks_idx]["type"], "tmpfs");
        assert_eq!(mounts[env_idx]["type"], "bind");
        assert_eq!(
            mounts[env_idx]["source"],
            expected_mask.to_string_lossy().as_ref()
        );
        assert!(
            mounts[env_idx]["options"]
                .as_array()
                .expect("env mount options")
                .iter()
                .any(|v| v == "noexec")
        );
        assert!(
            pos("/workspace/.git/hooks/pre-commit").is_none(),
            "child path inside already-masked directory must not emit nested bind mount"
        );
        assert!(
            pos("/workspace/codex-link").is_none(),
            "symlink deny target must not emit bind mount"
        );
        assert!(
            pos("/workspace/missing-secret").is_none(),
            "missing deny path must not create mount entry"
        );
        let masked_paths = plan.oci_config_json["linux"]["maskedPaths"]
            .as_array()
            .expect("maskedPaths");
        assert!(
            masked_paths
                .iter()
                .any(|v| v == "/workspace/missing-secret")
        );
        assert!(masked_paths.iter().any(|v| v == "/workspace/codex-link"));
        assert!(
            masked_paths
                .iter()
                .any(|v| v == "/workspace/.git/hooks/pre-commit")
        );
        // Verify /sandbox default tmpfs is present since no bind targets /sandbox.
        assert!(pos("/sandbox").is_some());

        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_compile_rejects_duplicate_root_and_denied_binds() {
        let mut policy = PolicyManifest::default();
        policy
            .filesystem_policy
            .deny
            .push("/workspace/.git/hooks".to_string());
        let flags = FeatureFlags::default();

        let mut dup = base_input(PathBuf::from("/tmp/r"));
        dup.host_binds.push(HostBindMount {
            host_path: PathBuf::from("/tmp/proj2"),
            guest_path: "/workspace/project".to_string(),
            read_only: true,
        });
        assert!(
            compile_linux_runsc(&policy, &dup, &flags)
                .expect_err("dup must fail")
                .contains("duplicate")
        );

        let mut root_bind = base_input(PathBuf::from("/tmp/r"));
        root_bind.host_binds = vec![HostBindMount {
            host_path: PathBuf::from("/tmp/proj"),
            guest_path: "/".to_string(),
            read_only: true,
        }];
        assert!(
            compile_linux_runsc(&policy, &root_bind, &flags)
                .expect_err("root bind must fail")
                .contains("other than '/'")
        );

        let mut under_deny = base_input(PathBuf::from("/tmp/r"));
        under_deny.host_binds = vec![HostBindMount {
            host_path: PathBuf::from("/tmp/evil-hooks"),
            guest_path: "/workspace/.git/hooks/sub".to_string(),
            read_only: false,
        }];
        assert!(
            compile_linux_runsc(&policy, &under_deny, &flags)
                .expect_err("denied child bind must fail")
                .contains("conflicts with denied path")
        );
    }

    #[test]
    fn test_compile_macos_sentrydarwin_and_seatbelt_fs_confinement() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-macos-compile-{}",
            generate_capability_token().expect("rand")
        ));
        let rootfs = tmp.join("rootfs");
        fs::create_dir_all(rootfs.join("usr")).expect("mkdir usr");
        fs::create_dir_all(rootfs.join("bin")).expect("mkdir bin");

        let policy = PolicyManifest::from_yaml_str(
            "version: 1\nnetwork_policies:\n  gh:\n    endpoints:\n      - host: github.com\n        port: 443\n",
        )
        .expect("parse");
        let mut input = base_input(rootfs.clone());
        input.workdir_guest = "/workspace".to_string();
        input.host_home_dir = Some(PathBuf::from("/Users/alice"));
        // Reverse order to verify sorting on macOS --mount flags as well.
        input.host_binds = vec![
            HostBindMount {
                host_path: PathBuf::from("/Users/alice/repo/ro-docs"),
                guest_path: "/workspace/docs".to_string(),
                read_only: true,
            },
            HostBindMount {
                host_path: PathBuf::from("/Users/alice/repo"),
                guest_path: "/workspace".to_string(),
                read_only: false,
            },
        ];
        input.extra_deny_paths = vec!["/workspace/.git/hooks".to_string()];

        let flags_on = FeatureFlags::default();
        let plan_on =
            compile_macos_sentrydarwin(&policy, &input, &flags_on).expect("compile macos");
        assert!(
            !plan_on
                .sentrydarwin_args
                .iter()
                .any(|a| a.starts_with("--rootfs"))
        );
        assert!(!plan_on.sentrydarwin_args.iter().any(|a| a == "--directfs"));
        assert!(
            plan_on
                .sentrydarwin_args
                .contains(&"--net=proxy".to_string())
        );
        assert!(
            plan_on
                .sentrydarwin_args
                .contains(&"--cwd=false".to_string())
        );
        let ws_pos = plan_on
            .sentrydarwin_args
            .iter()
            .position(|a| a == "/Users/alice/repo:/workspace:rw")
            .expect("ws mount");
        let docs_pos = plan_on
            .sentrydarwin_args
            .iter()
            .position(|a| a == "/Users/alice/repo/ro-docs:/workspace/docs:ro")
            .expect("docs mount");
        assert!(ws_pos < docs_pos, "parent mount must precede child mount");

        let sb = &plan_on.seatbelt_profile;
        assert!(sb.contains("(deny network-outbound)"));
        assert!(sb.contains("127.0.0.1:3128"));
        assert!(sb.contains("(deny file-write*)"));
        assert!(sb.contains("(allow file-write* (subpath \"/Users/alice/repo\"))"));
        assert!(sb.contains("(deny file-read-data (subpath \"/Users/alice\"))"));
        assert!(sb.contains("(allow file-read-data (subpath \"/Users/alice/repo/ro-docs\"))"));
        let allow_rw = sb
            .find("(allow file-write* (subpath \"/Users/alice/repo\"))")
            .expect("allow rw");
        let deny_ro = sb
            .find("(deny file-write* (subpath \"/Users/alice/repo/ro-docs\"))")
            .expect("deny ro");
        let deny_hooks = sb
            .find("(deny file-read* file-write* (subpath \"/Users/alice/repo/.git/hooks\"))")
            .expect("deny hooks");
        assert!(allow_rw < deny_ro, "RO deny must follow RW allow");
        assert!(allow_rw < deny_hooks, "hooks deny must follow RW allow");

        assert!(
            plan_on
                .guest_env
                .iter()
                .any(|v| v == "GSHELL_UPSTREAM_TCP=127.0.0.1:3128")
        );
        assert!(
            !plan_on
                .guest_env
                .iter()
                .any(|v| v.starts_with("GSHELL_UPSTREAM_UDS="))
        );
        assert_eq!(plan_on.guest_args, vec!["/bin/sh", "-c", "echo hi"]);

        let mut gw_input = input.clone();
        gw_input.macos_mcp_gateway_addr =
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44123));
        fs::create_dir_all(rootfs.join("usr/local/bin")).expect("mkdir bin");
        fs::write(rootfs.join("usr/local/bin/gshell-guest"), b"elf").expect("write shim");
        let plan_gw =
            compile_macos_sentrydarwin(&policy, &gw_input, &flags_on).expect("compile macos gw");
        assert!(
            plan_gw
                .guest_env
                .iter()
                .any(|v| v == "GSHELL_MCP_GATEWAY_UPSTREAM_TCP=127.0.0.1:44123")
        );
        assert!(
            !plan_gw
                .guest_env
                .iter()
                .any(|v| v.starts_with("GSHELL_MCP_GATEWAY_UPSTREAM_UDS="))
        );
        assert_eq!(
            plan_gw.guest_args,
            vec![
                "/usr/local/bin/gshell-guest",
                "--workdir",
                "/workspace",
                "--",
                "/bin/sh",
                "-c",
                "echo hi"
            ]
        );

        let mut flags_off = FeatureFlags::default();
        flags_off
            .flags
            .insert(crate::flags::FLAG_DISABLE_SEATBELT.to_string(), true);
        let plan_off =
            compile_macos_sentrydarwin(&policy, &input, &flags_off).expect("compile off");
        assert!(plan_off.seatbelt_profile.is_empty());

        // Control chars in paths must fail loudly instead of injecting SBPL rules.
        assert!(escape_sbpl_str("/bad\npath").is_err());
        assert_eq!(escape_sbpl_str("/a\"b\\c").expect("escape"), "/a\\\"b\\\\c");

        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_compile_active_agent_sets_env_and_path_prefix() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-agent-compile-{}",
            generate_capability_token().expect("rand")
        ));
        let policy = PolicyManifest::default();
        let mut input = base_input(tmp);
        input.active_agent = Some(AgentKind::Claude);
        let plan =
            compile_linux_runsc(&policy, &input, &FeatureFlags::default()).expect("compile plan");
        let env_arr = plan.oci_config_json["process"]["env"]
            .as_array()
            .expect("env array");
        assert!(env_arr.iter().any(|v| v == "GSHELL_AGENT=claude"));
        let path_entry = env_arr
            .iter()
            .filter_map(|v| v.as_str())
            .find(|s| s.starts_with("PATH="))
            .expect("PATH entry");
        assert!(
            path_entry.starts_with("PATH=/opt/gshell-agent/bin:"),
            "unexpected PATH: {path_entry}"
        );
    }

    #[test]
    fn test_compile_linux_host_rootfs_mode_zero_overlay_and_guest_shim_bind() {
        let policy = PolicyManifest::default();
        let mut input = base_input(PathBuf::from("/tmp/gshell-skeleton"));
        input.active_agent = Some(AgentKind::Claude);
        input.host_rootfs_mode = true;
        input.guest_shim_host = Some(PathBuf::from("/home/u/.local/bin/gshell-guest"));
        input.host_binds = vec![
            HostBindMount {
                host_path: PathBuf::from("/usr"),
                guest_path: "/usr".to_string(),
                read_only: true,
            },
            HostBindMount {
                host_path: PathBuf::from("/home/u/.claude"),
                guest_path: "/root/.claude".to_string(),
                read_only: false,
            },
        ];

        let plan =
            compile_linux_runsc(&policy, &input, &FeatureFlags::default()).expect("compile host");
        assert_eq!(plan.oci_config_json["root"]["readonly"], true);
        assert!(plan.runsc_args.contains(&"--overlay2=none".to_string()));
        assert!(plan.runsc_args.contains(&"--rootless".to_string()));
        assert!(plan.runsc_args.contains(&"--landlock=enabled".to_string()));
        assert!(plan.runsc_args.contains(&"--directfs=false".to_string()));

        let mounts = plan.oci_config_json["mounts"].as_array().expect("mounts");
        let root_tmpfs_idx = mounts
            .iter()
            .position(|m| m["destination"] == "/root" && m["type"] == "tmpfs")
            .expect("/root tmpfs mount");
        let dot_idx = mounts
            .iter()
            .position(|m| m["destination"] == "/root/.claude")
            .expect("/root/.claude bind");
        assert!(
            root_tmpfs_idx < dot_idx,
            "/root tmpfs must precede /root/.claude bind"
        );

        let shim_mount = mounts
            .iter()
            .find(|m| m["destination"] == "/run/gshell/gshell-guest")
            .expect("host gshell-guest bind");
        assert_eq!(shim_mount["source"], "/home/u/.local/bin/gshell-guest");
        assert!(
            shim_mount["options"]
                .as_array()
                .expect("options")
                .iter()
                .any(|v| v == "ro")
        );

        assert_eq!(
            plan.oci_config_json["process"]["args"][0],
            "/run/gshell/gshell-guest"
        );
        assert_eq!(
            plan.oci_config_json["process"]["capabilities"]["bounding"],
            json!(["CAP_SETFCAP"])
        );

        let path_entry = plan.oci_config_json["process"]["env"]
            .as_array()
            .expect("env")
            .iter()
            .filter_map(|v| v.as_str())
            .find(|s| s.starts_with("PATH="))
            .expect("PATH entry");
        assert!(
            !path_entry.contains("/opt/gshell-agent/bin"),
            "host_rootfs_mode must not prepend /opt/gshell-agent/bin without mount: {path_entry}"
        );
    }

    #[test]
    fn test_compile_linux_runsc_terminal_and_console_size() {
        let policy = PolicyManifest::default();
        let flags = FeatureFlags::default();

        // Non-interactive mode sets terminal=false and omits consoleSize.
        let mut non_tty = base_input(PathBuf::from("/tmp/gshell-tty-off"));
        non_tty.terminal = false;
        non_tty.console_size = Some((120, 40));
        let plan_off = compile_linux_runsc(&policy, &non_tty, &flags).expect("compile non-tty");
        assert_eq!(plan_off.oci_config_json["process"]["terminal"], false);
        assert!(
            plan_off.oci_config_json["process"]
                .get("consoleSize")
                .is_none()
        );

        // Interactive PTY sets terminal=true, consoleSize, and default TERM=xterm-256color.
        let mut tty_in = base_input(PathBuf::from("/tmp/gshell-tty-on"));
        tty_in.terminal = true;
        tty_in.console_size = Some((120, 40));
        let plan_on = compile_linux_runsc(&policy, &tty_in, &flags).expect("compile tty");
        assert_eq!(plan_on.oci_config_json["process"]["terminal"], true);
        assert_eq!(
            plan_on.oci_config_json["process"]["consoleSize"],
            json!({ "height": 40, "width": 120 })
        );
        let env_on = plan_on.oci_config_json["process"]["env"]
            .as_array()
            .expect("env array");
        assert!(env_on.iter().any(|v| v == "TERM=xterm-256color"));

        // Explicit TERM is preserved rather than overwritten.
        tty_in
            .extra_env
            .insert("TERM".to_string(), "screen-256color".to_string());
        let plan_custom =
            compile_linux_runsc(&policy, &tty_in, &flags).expect("compile custom TERM");
        let env_custom = plan_custom.oci_config_json["process"]["env"]
            .as_array()
            .expect("env array");
        assert!(env_custom.iter().any(|v| v == "TERM=screen-256color"));
        assert!(!env_custom.iter().any(|v| v == "TERM=xterm-256color"));
    }

    #[test]
    fn test_compile_persist_init_and_exec_process() {
        let policy = PolicyManifest::default();
        let flags = FeatureFlags::default();

        let mut missing_shim = base_input(PathBuf::from("/tmp/gshell-persist-nosshim"));
        missing_shim.persist_init = true;
        assert!(
            compile_linux_runsc(&policy, &missing_shim, &flags)
                .expect_err("must require gshell-guest")
                .contains("gshell-guest")
        );

        let mut p_in = base_input(PathBuf::from("/tmp/gshell-persist-ok"));
        p_in.persist_init = true;
        p_in.guest_shim_host = Some(PathBuf::from("/usr/local/bin/gshell-guest"));
        p_in.terminal = true;
        p_in.console_size = Some((120, 40));
        let plan = compile_linux_runsc(&policy, &p_in, &flags).expect("compile persist");
        assert_eq!(
            plan.oci_config_json["process"]["args"],
            json!(["/run/gshell/gshell-guest", "--persist-init"])
        );
        assert_eq!(plan.oci_config_json["process"]["terminal"], false);
        assert!(plan.oci_config_json["process"].get("consoleSize").is_none());

        let mut extra = BTreeMap::new();
        extra.insert("GSHELL_HMAC_SECRET".to_string(), "should-strip".to_string());
        extra.insert("GSHELL_UPSTREAM_UDS".to_string(), "/run/bad".to_string());
        extra.insert("HERMES_HOME".to_string(), "/root/.hermes".to_string());
        let exec_proc = compile_linux_exec_process(
            &policy,
            &flags,
            "/run/gshell/gshell-guest",
            "/workspace/project",
            &["hermes".to_string(), "-q".to_string(), "hi".to_string()],
            &extra,
            Some(&AgentKind::Custom("hermes".to_string())),
            true,
            true,
            Some((100, 30)),
        )
        .expect("compile exec process");
        assert_eq!(exec_proc["terminal"], true);
        assert_eq!(
            exec_proc["consoleSize"],
            json!({ "height": 30, "width": 100 })
        );
        assert_eq!(
            exec_proc["args"],
            json!([
                "/run/gshell/gshell-guest",
                "--exec-child",
                "--workdir",
                "/workspace/project",
                "--",
                "hermes",
                "-q",
                "hi"
            ])
        );
        assert_eq!(
            exec_proc["capabilities"]["bounding"],
            json!(["CAP_SETFCAP"])
        );
        let env_arr = exec_proc["env"].as_array().expect("env");
        assert!(env_arr.iter().any(|v| v == "HERMES_HOME=/root/.hermes"));
        assert!(
            !env_arr
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("GSHELL_HMAC_SECRET="))
        );
        assert!(
            !env_arr
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("GSHELL_UPSTREAM_UDS="))
        );
    }
}
