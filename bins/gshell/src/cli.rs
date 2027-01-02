//! Command-line argument parsing and default path resolution for `gshell`.
//!
//! Defines all subcommands (`run`, `ps`, `stop`, `clean`, `logs`, `policy`,
//! `tools`, `rootfs`, `daemon`, `doctor`, `healthcheck`) and validates flags.

use penguin_sandbox_core::agent::AgentKind;
use penguin_sandbox_core::compiler::HostBindMount;
use penguin_sandbox_core::layering::{LayerKind, discover_overlay_files};
use penguin_sandbox_core::plugin::{HostPlatform, PluginArch, PluginKind, PluginTarget};
use penguin_sandbox_core::policy::{
    GitParentRepoMount, McpIsolationMode, is_normalized_absolute_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Sub-actions under `gshell mcp`.
///
/// Manages declarative `mcp_servers:` selection across `policy.d/90-mcp-overrides.yaml`
/// and agent configuration files (`~/.claude.json`, `~/.codex/config.toml`,
/// `~/.gemini/config/mcp_config.json`, `~/.config/opencode/opencode.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCommand {
    /// List configured MCP servers and their availability on the host.
    List {
        /// Path to `agent-policy.yaml`.
        policy_path: PathBuf,
        /// Explicit extra policy overlay YAML files merged in order.
        policy_overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Enable an MCP server in `<config_dir>/policy.d/90-mcp-overrides.yaml`.
    Enable {
        /// MCP server identifier defined in policy.
        name: String,
        /// Optional agent allowlist (`claude,codex,agy,opencode`).
        agents: Vec<AgentKind>,
        /// Skip syncing agent config files after updating the override.
        no_sync: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Disable an MCP server in `<config_dir>/policy.d/90-mcp-overrides.yaml`.
    Disable {
        /// MCP server identifier defined in policy.
        name: String,
        /// Skip syncing agent config files after updating the override.
        no_sync: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Configure optional per-MCP isolation (`host` or `os`) and inline tool filters.
    Isolate {
        /// MCP server identifier defined in policy.
        name: String,
        /// Optional isolation mode (`host` unsandboxed broker, or `os` Landlock/Seatbelt).
        mode: Option<McpIsolationMode>,
        /// Optional enforcement posture (`best_effort` or `hard_requirement`).
        compatibility: Option<String>,
        /// Optional host paths granted read-only access under `mode: os`.
        fs_ro: Vec<String>,
        /// Optional host paths granted read-write access under `mode: os`.
        fs_rw: Vec<String>,
        /// Optional loopback socket toggle under `mode: os`.
        allow_loopback: Option<bool>,
        /// Optional non-loopback network access toggle under `mode: os`.
        allow_network: Option<bool>,
        /// Optional TCP connect port allowlist (`1..=65535`).
        allow_tcp_ports: Vec<u16>,
        /// Optional inline JSON-RPC allowlist globs restricting exposed/callable tools.
        allow_tools: Vec<String>,
        /// Optional inline JSON-RPC denylist globs taking precedence over `allow_tools`.
        deny_tools: Vec<String>,
        /// Remove `isolation`, `allow_tools`, and `deny_tools` overrides for this server.
        reset: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Sync enabled policy MCP servers into selected agent configs.
    Sync {
        /// Path to `agent-policy.yaml`.
        policy_path: PathBuf,
        /// Explicit extra policy overlay YAML files merged in order.
        policy_overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Target agents to update (defaults to all registered agents/harnesses).
        agents: Vec<AgentKind>,
        /// Optional additional home directories synced alongside `$HOME`.
        target_homes: Vec<PathBuf>,
        /// Also register `stdio` servers whose command is not currently installed on disk.
        all: bool,
        /// Overwrite unrelated custom commands already present in agent configs.
        force: bool,
        /// Print planned updates without modifying files.
        dry_run: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
}

/// Sub-actions under `gshell plugin marketplace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarketplaceCommand {
    /// List built-in and registered external marketplaces.
    List { json: bool },
    /// Register a local directory or immutably-pinned git marketplace.
    Add {
        source: String,
        alias: Option<String>,
        pinned_ref: Option<String>,
        json: bool,
    },
    /// Refresh one or all external marketplaces.
    Update { name: Option<String>, json: bool },
    /// Remove an external marketplace registration.
    Remove { name: String, json: bool },
}

/// Sub-actions under `gshell plugin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginCommand {
    /// Manage registered plugin marketplaces.
    Marketplace(MarketplaceCommand),
    /// List available or installed plugins.
    List {
        available: bool,
        installed: bool,
        marketplace: Option<String>,
        kind: Option<PluginKind>,
        category: Option<String>,
        platform: Option<HostPlatform>,
        arch: Option<PluginArch>,
        tag: Option<String>,
        json: bool,
    },
    /// Inspect manifest and capability summary for one plugin.
    Info {
        spec: String,
        platform: Option<HostPlatform>,
        arch: Option<PluginArch>,
        json: bool,
    },
    /// Validate one or more plugin directories across all declared targets.
    Validate { paths: Vec<PathBuf>, json: bool },
    /// Build validated multi-target `.gshell-plugin.tar.gz` archives.
    Build {
        sources: Vec<String>,
        all: bool,
        out_dir: PathBuf,
        targets: Vec<PluginTarget>,
        json: bool,
    },
    /// Install plugins (and `requires` dependencies), reload `gshelld`, and sync MCPs.
    Install {
        specs: Vec<String>,
        bin_dir: Option<PathBuf>,
        platform: Option<HostPlatform>,
        arch: Option<PluginArch>,
        force_platform: bool,
        no_sync: bool,
        json: bool,
    },
    /// Uninstall plugins, remove drop-ins/wrappers, reload `gshelld`, and sync MCPs.
    Uninstall {
        names: Vec<String>,
        bin_dir: Option<PathBuf>,
        force: bool,
        no_sync: bool,
        json: bool,
    },
    /// Enable an installed plugin.
    Enable {
        name: String,
        bin_dir: Option<PathBuf>,
        platform: Option<HostPlatform>,
        arch: Option<PluginArch>,
        no_sync: bool,
        json: bool,
    },
    /// Disable an installed plugin without removing its package files.
    Disable {
        name: String,
        bin_dir: Option<PathBuf>,
        no_sync: bool,
        json: bool,
    },
}

/// Subcommands under `gshell session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCommand {
    /// List persistent sessions and their live status.
    List {
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Stop one named persistent session or all sessions.
    Stop {
        /// Target session name (required unless `all` is true).
        name: Option<String>,
        /// Stop every tracked persistent session.
        all: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Restart persistent session container(s) so the next command boots with updated binaries/features.
    Restart {
        /// Target session name (required unless `all` or `outdated` is true).
        name: Option<String>,
        /// Restart every running persistent session.
        all: bool,
        /// Restart only running persistent sessions with an outdated `gshell-guest` build.
        outdated: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Remove stale/stopped persistent session bundles and records.
    Clean {
        /// Emit machine-readable JSON output.
        json: bool,
    },
}

/// Validates a persistent session name (`[a-z0-9][a-z0-9._-]{0,63}`, no `..`, `/`, or `\`).
pub fn is_valid_session_name(raw: &str) -> bool {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = norm.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if norm.contains("..") || norm.contains('/') || norm.contains('\\') {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

/// Sub-actions under `gshell harness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessCommand {
    /// List all built-in and installed declarative coding-agent harnesses.
    List { json: bool },
}

/// Sub-actions under `gshell kube`.
///
/// Manages host-side Kubernetes API proxy context rules (`policy.d/90-kube-overrides.yaml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KubeCommand {
    /// List host kubeconfig contexts and their effective proxy access mode.
    List {
        /// Path to `agent-policy.yaml`.
        policy_path: PathBuf,
        /// Explicit extra policy overlay YAML files merged in order.
        policy_overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Allow full `read_write` access to an exact context or glob pattern.
    Allow {
        /// Exact context name or `*`/`?` glob pattern.
        pattern: String,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Restrict an exact context or glob pattern to `read_only`.
    ReadOnly {
        /// Exact context name or `*`/`?` glob pattern.
        pattern: String,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Block an exact context or glob pattern completely (`deny`).
    Deny {
        /// Exact context name or `*`/`?` glob pattern.
        pattern: String,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Remove `policy.d/90-kube-overrides.yaml` and reload `gshelld`.
    Reset {
        /// Emit machine-readable JSON output.
        json: bool,
    },
}

/// Top-level `gshell` CLI subcommands.
///
/// Each variant carries validated options parsed from `std::env::args`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Launch an agent command inside an isolated gVisor/Sentry sandbox.
    Run(RunOptions),
    /// Manage host-side Kubernetes API proxy context rules.
    Kube(KubeCommand),
    /// List registered sandboxes tracked by `gshelld`.
    Ps {
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Stop a running sandbox by identifier.
    Stop {
        /// Target sandbox identifier (`gs-...`).
        sandbox_id: String,
    },
    /// Reap dead or expired sandboxes and stale sockets.
    Clean {
        /// Maximum idle age in hours before reaping.
        max_age_hours: u64,
        /// Clean all non-running sandboxes regardless of age.
        all: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Display egress proxy audit events from `gshelld`.
    Logs {
        /// Filter audit events to a single sandbox ID.
        sandbox: Option<String>,
        /// Maximum number of recent audit events to return.
        limit: usize,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Validate an OpenShell policy manifest.
    PolicyLint {
        /// Path to `agent-policy.yaml` (defaults to standard config lookup).
        policy_path: PathBuf,
        /// Explicit extra policy overlay YAML files merged in order.
        policy_overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Inspect, verify, sync, or install tools defined in `tools.yaml`.
    Tools(ToolsCommand),
    /// Pull or build the guest root filesystem from `tools.yaml`.
    Rootfs(RootfsCommand),
    /// Start, stop, or inspect the `gshelld` background daemon.
    Daemon(DaemonAction),
    /// Check host runtime prerequisites and daemon connectivity.
    Doctor {
        /// Emit machine-readable JSON output.
        json: bool,
    },
    /// Probe `gshelld` health via control UDS `Ping`.
    Healthcheck,
    /// Register a sandbox with `gshelld` and persist its `hmac_secret` to a `0600` file.
    SandboxRegister {
        /// Path to `agent-policy.yaml`.
        policy_path: PathBuf,
        /// Explicit extra policy overlay YAML files merged in order.
        policy_overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Host working directory path for the sandbox.
        workdir: PathBuf,
        /// Optional friendly sandbox label.
        name: Option<String>,
        /// Destination `0600` file receiving the generated per-sandbox HMAC secret.
        secret_file: PathBuf,
        /// Optional active coding agent scoping policy rules and credentials.
        agent: Option<AgentKind>,
        /// Emit machine-readable JSON output (never prints the raw secret).
        json: bool,
    },
    /// Inspect, enable, disable, or sync host-bridged MCP servers from policy.
    Mcp(McpCommand),
    /// Manage the cross-platform plugin marketplace and installed plugins.
    Plugin(PluginCommand),
    /// Inspect built-in and installed coding-agent harnesses.
    Harness(HarnessCommand),
    /// Manage reusable long-lived persistent sandbox sessions (`--persist`).
    Session(SessionCommand),
    /// Reload live policies and inspect/restart/stop outdated running sandboxes.
    Upgrade(UpgradeOptions),
    /// Internal trampoline executed inside `systemd-run --user --scope`.
    InternalExecRunsc {
        /// Optional serialized `LandlockPlan` JSON path enforced before `execv`.
        landlock_plan: Option<PathBuf>,
        /// Resolved path to the host `runsc` binary.
        runsc_bin: PathBuf,
        /// Arguments forwarded verbatim to `runsc`.
        runsc_args: Vec<String>,
    },
}

/// Options for `gshell run`.
///
/// Configures policy, active agent, working directory, mounts, rootfs,
/// standalone mode, and dry-run plan output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    /// Path to `agent-policy.yaml`.
    pub policy_path: PathBuf,
    /// Explicit extra policy overlay YAML files merged in order.
    pub policy_overlays: Vec<PathBuf>,
    /// Disable automatic org/user policy overlay discovery.
    pub no_overlays: bool,
    /// Host workspace directory mounted at `/workspace` (Linux) or chdir (macOS).
    pub workdir: PathBuf,
    /// Also bind-mount the workspace root at its canonical host path for IDE parity.
    pub mirror_workdir: bool,
    /// Optional CLI/env override for `filesystem_policy.git_parent_repo_mount` (`rw`, `ro`, or `none`).
    pub git_parent_repo: Option<GitParentRepoMount>,
    /// Optional active agent selecting staged binaries, dotdir, and scoped policy.
    pub agent: Option<AgentKind>,
    /// Root directory containing per-agent staged subdirectories (`<agents_dir>/<agent>`).
    pub agents_dir: PathBuf,
    /// Optional `<host>:<guest>` agent dot-directory mount (`GSHELL_SANDBOX_DOT`).
    pub agent_dot: Option<(PathBuf, String)>,
    /// Additional `--mount <host:guest[:ro|:rw]>` bind mounts.
    pub mounts: Vec<HostBindMount>,
    /// Optional human-friendly sandbox label.
    pub name: Option<String>,
    /// Guest root filesystem directory.
    pub rootfs: PathBuf,
    /// Whether `--rootfs` was explicitly supplied on the command line.
    pub rootfs_explicit: bool,
    /// Optional CLI override for `gvisor.rootfs_mode` (`"auto"`, `"host"`, or `"image"`).
    pub rootfs_mode: Option<String>,
    /// Optional reusable persistent session key (`--persist <name>`, Linux `runsc` only).
    pub persist: Option<String>,
    /// Enable the host-side Orca bot RPC and MCP bridge (bot sessions only).
    pub orca_bot: bool,
    /// Run the egress proxy in-process without connecting to `gshelld`.
    pub standalone: bool,
    /// Emit compiled runtime plan JSON and exit without spawning the sandbox.
    pub dry_run: bool,
    /// Emit verbose DEBUG/INFO/WARN logs, systemd scope output, and guest bridge diagnostics.
    pub debug: bool,
    /// Extra guest environment variables supplied via `--env` or `--env-from`.
    pub extra_env: BTreeMap<String, String>,
    /// Guest command and arguments to run inside the sandbox.
    pub command: Vec<String>,
}

/// Sub-actions under `gshell tools`.
///
/// Supports catalog listing, ELF arch verification, host overlay staging, and
/// selective or full tool provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolsCommand {
    /// List packages, pinned binaries, wrappers, and overlays in `tools.yaml`.
    List {
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
    },
    /// Verify `tools.yaml` manifest and, when `--rootfs` is set, guest binary ELF archs.
    Verify {
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Optional target guest rootfs directory to verify ELF binaries inside.
        rootfs: Option<PathBuf>,
        /// Target CPU architecture (`amd64` or `arm64`).
        arch: String,
        /// Optional subset of agents to verify inside `agents_dir`.
        agents: Vec<AgentKind>,
        /// Per-agent staging root directory.
        agents_dir: PathBuf,
    },
    /// Stage matching host ELF overlays (such as `gshell-guest`) into `rootfs`.
    Sync {
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Target guest rootfs directory.
        rootfs: PathBuf,
        /// Target CPU architecture (`amd64` or `arm64`).
        arch: String,
        /// Optional subset of agents to stage inside `agents_dir`.
        agents: Vec<AgentKind>,
        /// Per-agent staging root directory.
        agents_dir: PathBuf,
    },
    /// Provision all tools, one named tool, or one agent into `rootfs`/`agents_dir`.
    Install {
        /// Optional single tool name from `tools.yaml`.
        tool: Option<String>,
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Target guest rootfs directory.
        rootfs: PathBuf,
        /// Target CPU architecture (`amd64` or `arm64`).
        arch: String,
        /// Optional subset of agents (when single agent, provisions its staged dir).
        agents: Vec<AgentKind>,
        /// Per-agent staging root directory.
        agents_dir: PathBuf,
        /// Print rendered provisioning script without executing it.
        dry_run: bool,
    },
}

/// Sub-actions under `gshell rootfs`.
///
/// Supports OCI base extraction (`pull`) and end-to-end rootfs assembly (`build`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootfsCommand {
    /// Pull and extract the digest-pinned OCI base image into `rootfs`.
    Pull {
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Destination rootfs directory.
        rootfs: PathBuf,
        /// Target CPU architecture (`amd64` or `arm64`).
        arch: String,
        /// Print pull target metadata without downloading or extracting.
        dry_run: bool,
    },
    /// Pull the OCI base image, stage overlays, and run tool provisioning.
    Build {
        /// Path to `tools.yaml`.
        manifest: PathBuf,
        /// Explicit extra tools overlay YAML files merged in order.
        overlays: Vec<PathBuf>,
        /// Disable automatic org/user overlay discovery.
        no_overlays: bool,
        /// Destination rootfs directory.
        rootfs: PathBuf,
        /// Target CPU architecture (`amd64` or `arm64`).
        arch: String,
        /// Optional subset of agents to stage under `agents_dir`.
        agents: Vec<AgentKind>,
        /// Per-agent staging root directory.
        agents_dir: PathBuf,
        /// Print build actions and provisioning script without mutating disk.
        dry_run: bool,
    },
}

/// Options for `gshell upgrade`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeOptions {
    /// Target only sandboxes running an older `gshell-guest` build or version (default).
    pub outdated: bool,
    /// Target all running sandboxes regardless of fingerprint.
    pub all: bool,
    /// Target a single sandbox ID explicitly (allows stopping even Orca-managed ones).
    pub sandbox: Option<String>,
    /// Target a single persistent session by name.
    pub session: Option<String>,
    /// Restart targeted persistent sessions so their next command boots fresh.
    pub restart_sessions: bool,
    /// Stop targeted standalone (non-Orca, non-persistent) sandboxes and print resume commands.
    pub stop_standalone: bool,
    /// Report planned actions without reloading or stopping anything.
    pub dry_run: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Sub-actions under `gshell daemon`.
///
/// Manages lifecycle operations on the local `gshelld` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonAction {
    /// Start `gshelld` detached if it is not already responding.
    Start,
    /// Send `DaemonRequest::Shutdown` to `gshelld`.
    Stop,
    /// Query `DaemonRequest::Ping` and display daemon status.
    Status,
    /// Send `DaemonRequest::Reload` to hot-swap daemon config and live sandbox policies.
    Reload,
}

/// Resolves the default `agent-policy.yaml` path via env and XDG fallbacks.
///
/// Checks `$GSHELL_CONFIG_DIR/agent-policy.yaml`, then
/// `$XDG_CONFIG_HOME/gshell/agent-policy.yaml`, then `~/.config/gshell/agent-policy.yaml`.
pub fn default_policy_path() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("agent-policy.yaml");
    }
    config_base_dir().join("gshell").join("agent-policy.yaml")
}

/// Resolves the default `tools.yaml` manifest path.
///
/// Checks `$GSHELL_CONFIG_DIR/tools.yaml`, `$XDG_CONFIG_HOME/gshell/tools.yaml`,
/// `~/.config/gshell/tools.yaml`, and falls back to `./tools.yaml` if present.
pub fn default_tools_manifest_path() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("tools.yaml");
    }
    let xdg = config_base_dir().join("gshell").join("tools.yaml");
    if xdg.exists() {
        return xdg;
    }
    let local = PathBuf::from("tools.yaml");
    if local.exists() {
        return local;
    }
    xdg
}

/// Resolves the default guest rootfs directory.
///
/// Checks `$GSHELL_ROOTFS_DIR`, then `$XDG_DATA_HOME/gshell/rootfs`, then
/// `~/.local/share/gshell/rootfs`.
pub fn default_rootfs_dir() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_ROOTFS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let data_base = env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    data_base.join("gshell").join("rootfs")
}

/// Resolves the default directory holding per-agent staged subdirectories.
///
/// Checks `$GSHELL_AGENTS_DIR`, then `$XDG_DATA_HOME/gshell/agents`, then
/// `~/.local/share/gshell/agents`.
pub fn default_agents_dir() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_AGENTS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let data_base = env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    data_base.join("gshell").join("agents")
}

/// Returns the default OCI blob cache directory under XDG cache.
///
/// Used by `gshell rootfs pull` and `gshell rootfs build`.
pub fn default_oci_cache_dir() -> PathBuf {
    let cache_base = env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    cache_base.join("gshell").join("oci")
}

/// Returns the base XDG configuration directory (`$XDG_CONFIG_HOME` or `~/.config`).
///
/// Falls back to `/tmp` only when neither `XDG_CONFIG_HOME` nor `HOME` is set.
fn config_base_dir() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// Detects and normalizes the host CPU architecture into `"amd64"` or `"arm64"`.
///
/// Maps `std::env::consts::ARCH` (`x86_64` / `aarch64`) to OCI architecture names.
pub fn default_host_arch() -> String {
    match env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

/// Expands a leading `~` or `~/` path prefix using `$HOME`.
///
/// Fails loudly when `$HOME` is unset or empty for tilde-prefixed paths.
pub fn expand_tilde_path(raw: &str) -> Result<PathBuf, String> {
    if raw == "~" {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("HOME must be set to expand path '{raw}'"))?;
        return Ok(PathBuf::from(home));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("HOME must be set to expand path '{raw}'"))?;
        return Ok(PathBuf::from(home).join(rest));
    }
    Ok(PathBuf::from(raw))
}

/// Resolves ordered overlay YAML files from auto-discovery and explicit CLI flags.
///
/// Disables auto-discovery when `no_overlays` is true or `GSHELL_NO_OVERLAYS=1`,
/// while still applying explicit `--overlay` paths (failing loudly if missing) and
/// deduplicating by canonical path.
pub fn resolve_effective_overlays(
    base_path: &Path,
    kind: LayerKind,
    cli_overlays: &[PathBuf],
    no_overlays: bool,
) -> Result<Vec<PathBuf>, String> {
    let skip_auto = no_overlays || env::var("GSHELL_NO_OVERLAYS").ok().as_deref() == Some("1");
    let mut out = if skip_auto {
        Vec::new()
    } else {
        discover_overlay_files(base_path, kind, None)?
    };
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(canon_base) = fs::canonicalize(base_path) {
        seen.insert(canon_base);
    }
    for p in &out {
        seen.insert(fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
    }
    for raw in cli_overlays {
        let expanded = expand_tilde_path(&raw.to_string_lossy())?;
        if !expanded.is_file() {
            return Err(format!(
                "overlay file does not exist: {}",
                expanded.display()
            ));
        }
        let key = fs::canonicalize(&expanded).unwrap_or_else(|_| expanded.clone());
        if seen.insert(key) {
            out.push(expanded);
        }
    }
    Ok(out)
}

/// Parses `--mount <host:guest[:ro|:rw]>` into a [`HostBindMount`].
///
/// Expands leading `~` on host paths, validates normalized guest destinations
/// (excluding `/`), and rejects unknown access modes.
pub fn parse_mount_spec(spec: &str) -> Result<HostBindMount, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    let (host, guest, mode) = match parts.as_slice() {
        [h, g] => (*h, *g, "rw"),
        [h, g, m] => (*h, *g, *m),
        _ => {
            return Err(format!(
                "invalid --mount '{spec}' (expected <host:guest[:ro|:rw]>)"
            ));
        }
    };
    if host.trim().is_empty() || guest.trim().is_empty() {
        return Err(format!("empty host or guest path in --mount '{spec}'"));
    }
    if !is_normalized_absolute_path(guest) || guest == "/" {
        return Err(format!(
            "invalid guest path '{guest}' in --mount '{spec}' (must be normalized absolute path other than '/')"
        ));
    }
    let read_only = match mode {
        "ro" => true,
        "rw" => false,
        other => {
            return Err(format!(
                "invalid mount mode '{other}' in '{spec}' (expected ro or rw)"
            ));
        }
    };
    let host_path = expand_tilde_path(host)?;
    Ok(HostBindMount {
        host_path,
        guest_path: guest.to_string(),
        read_only,
    })
}

/// Parses `--agent-dot <host:guest>` or a dot-relative shorthand (e.g. `.claude`).
///
/// Expands leading `~` on explicit host paths, validates normalized guest paths
/// (excluding `/`), and resolves shorthand dot paths to `$HOME/<spec>:/root/<spec>`.
pub fn parse_agent_dot_spec(spec: &str) -> Result<(PathBuf, String), String> {
    if let Some((host, guest)) = spec.split_once(':') {
        if host.trim().is_empty() || guest.trim().is_empty() {
            return Err(format!("empty host or guest path in --agent-dot '{spec}'"));
        }
        if !is_normalized_absolute_path(guest) || guest == "/" {
            return Err(format!(
                "invalid guest path '{guest}' in --agent-dot '{spec}' (must be normalized absolute path other than '/')"
            ));
        }
        let host_path = expand_tilde_path(host)?;
        return Ok((host_path, guest.to_string()));
    }
    if spec.starts_with('.') {
        let has_parent = Path::new(spec)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        if spec == "." || spec == ".." || has_parent || spec.contains('\\') {
            return Err(format!("invalid --agent-dot shorthand '{spec}'"));
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("HOME must be set to resolve --agent-dot shorthand '{spec}'"))?;
        return Ok((PathBuf::from(home).join(spec), format!("/root/{spec}")));
    }
    Err(format!(
        "invalid --agent-dot '{spec}' (expected <host:guest> or dot-relative path)"
    ))
}

/// Returns `true` when `args` request verbose `--debug` logging for `gshell`.
///
/// Matches a leading `--debug` before the subcommand, or `--debug` inside
/// `gshell run` strictly before `--` and before the positional guest command.
pub fn args_request_debug(args: &[String]) -> bool {
    if args.first().map(String::as_str) == Some("--debug") {
        return true;
    }
    if args.first().map(String::as_str) != Some("run") {
        return false;
    }
    let mut idx = 1;
    while idx < args.len() {
        match args[idx].as_str() {
            "--" => return false,
            "--debug" => return true,
            "--policy" | "--overlay" | "--workdir" | "--agent" | "--agents-dir" | "--agent-dot"
            | "--mount" | "--name" | "--rootfs" | "--rootfs-mode" | "--persist"
            | "--git-parent-repo" | "--env" | "--env-from" => {
                idx += 2;
            }
            "--no-overlays" | "--mirror-workdir" | "--orca-bot" | "--standalone" | "--dry-run"
            | "-h" | "--help" => {
                idx += 1;
            }
            flag if flag.starts_with('-') => {
                idx += 1;
            }
            _ => return false,
        }
    }
    false
}

/// Parses CLI arguments (excluding argv[0]) into a validated [`CliCommand`].
///
/// Fails loudly with contextual usage text on missing arguments or unknown flags.
pub fn parse_cli<I>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let raw: Vec<String> = args.into_iter().collect();
    let mut leading_debug = false;
    let mut idx = 0;
    while idx < raw.len() && raw[idx] == "--debug" {
        leading_debug = true;
        idx += 1;
    }
    if idx >= raw.len() || raw[idx] == "-h" || raw[idx] == "--help" {
        return Err(usage_text());
    }

    let sub = raw[idx].as_str();
    let rest = &raw[idx + 1..];
    match sub {
        "run" => {
            let mut cmd = parse_run(rest)?;
            if leading_debug && let CliCommand::Run(ref mut opts) = cmd {
                opts.debug = true;
            }
            Ok(cmd)
        }
        "ps" => parse_ps(rest),
        "stop" => parse_stop(rest),
        "clean" | "cleanup" | "prune" => parse_clean(rest),
        "logs" => parse_logs(rest),
        "policy" => parse_policy(rest),
        "tools" => parse_tools(rest),
        "rootfs" => parse_rootfs(rest),
        "daemon" => parse_daemon(rest),
        "upgrade" => parse_upgrade(rest),
        "sandbox" => parse_sandbox(rest),
        "mcp" => parse_mcp(rest),
        "plugin" => parse_plugin(rest),
        "harness" => parse_harness(rest),
        "session" => parse_session(rest),
        "kube" => parse_kube(rest),
        "doctor" => parse_doctor(rest),
        "__exec-runsc" => parse_internal_exec_runsc(rest),
        "healthcheck" => {
            if !rest.is_empty() {
                return Err("gshell healthcheck takes no arguments".to_string());
            }
            Ok(CliCommand::Healthcheck)
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage_text())),
    }
}

/// Returns `true` when `key` is a valid POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Returns `true` when `key` is reserved for `gshell` security/proxy plumbing.
fn is_reserved_env_key(key: &str) -> bool {
    matches!(
        key,
        "GSHELL_HMAC_SECRET"
            | "GSHELL_SANDBOX_ID"
            | "GSHELL_UPSTREAM_UDS"
            | "GSHELL_UPSTREAM_TCP"
            | "GSHELL_MCP_UPSTREAM_UDS"
            | "GSHELL_MCP_UPSTREAM_TCP"
            | "GSHELL_MCP_LOCAL_ADDR"
            | "GSHELL_MCP_GATEWAY_UPSTREAM_UDS"
            | "GSHELL_MCP_GATEWAY_UPSTREAM_TCP"
            | "GSHELL_MCP_GATEWAY_LOCAL_ADDR"
            | "GSHELL_GIT_SIGN_UPSTREAM_UDS"
            | "GSHELL_GIT_SIGN_UPSTREAM_TCP"
            | "GSHELL_GIT_SIGN_LOCAL_ADDR"
            | "GSHELL_GIT_SIGN_FORMAT"
            | "GSHELL_KUBE_UPSTREAM_UDS"
            | "GSHELL_KUBE_UPSTREAM_TCP"
            | "KUBECONFIG"
            | "GSHELL_SANDBOX"
            | "GSHELL_PROXY_PORT"
            | "GSHELL_ALLOW_USERNS"
            | "GSHELL_AGENT"
            | "GSHELL_SANDBOX_DOT"
    ) || matches!(
        key.to_ascii_uppercase().as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
    )
}

/// Parses `gshell run` flags and trailing command arguments.
///
/// Supports `--` before the guest command as well as positional command start.
fn parse_run(args: &[String]) -> Result<CliCommand, String> {
    let mut policy_path = default_policy_path();
    let mut policy_overlays: Vec<PathBuf> = Vec::new();
    let mut no_overlays = false;
    let mut workdir =
        env::current_dir().map_err(|e| format!("failed to determine current directory: {e}"))?;
    let mut mirror_workdir = false;
    let mut git_parent_repo: Option<GitParentRepoMount> = None;
    let mut agent: Option<AgentKind> = None;
    let mut agents_dir = default_agents_dir();
    let mut agent_dot: Option<(PathBuf, String)> = None;
    let mut mounts: Vec<HostBindMount> = Vec::new();
    let mut seen_mount_guests: BTreeSet<String> = BTreeSet::new();
    let mut name: Option<String> = None;
    let mut rootfs = default_rootfs_dir();
    let mut rootfs_explicit = false;
    let mut rootfs_mode: Option<String> = None;
    let mut persist: Option<String> = None;
    let mut orca_bot = false;
    let mut standalone = false;
    let mut dry_run = false;
    let mut debug = false;
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
    let mut command: Vec<String> = Vec::new();

    let mut i = 0;
    let mut after_sep = false;
    while i < args.len() {
        if after_sep {
            command.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                after_sep = true;
            }
            "--policy" => {
                i += 1;
                policy_path = PathBuf::from(require_arg(args, i, "--policy")?);
            }
            "--overlay" => {
                i += 1;
                policy_overlays.push(PathBuf::from(require_arg(args, i, "--overlay")?));
            }
            "--no-overlays" => {
                no_overlays = true;
            }
            "--workdir" => {
                i += 1;
                workdir = PathBuf::from(require_arg(args, i, "--workdir")?);
            }
            "--mirror-workdir" => {
                mirror_workdir = true;
            }
            "--git-parent-repo" => {
                i += 1;
                git_parent_repo = Some(GitParentRepoMount::parse(require_arg(
                    args,
                    i,
                    "--git-parent-repo",
                )?)?);
            }
            "--agent" => {
                i += 1;
                agent = Some(AgentKind::parse(require_arg(args, i, "--agent")?)?);
            }
            "--agents-dir" => {
                i += 1;
                agents_dir = PathBuf::from(require_arg(args, i, "--agents-dir")?);
            }
            "--agent-dot" => {
                i += 1;
                agent_dot = Some(parse_agent_dot_spec(require_arg(args, i, "--agent-dot")?)?);
            }
            "--mount" => {
                i += 1;
                let m = parse_mount_spec(require_arg(args, i, "--mount")?)?;
                if !seen_mount_guests.insert(m.guest_path.clone()) {
                    return Err(format!("duplicate --mount destination '{}'", m.guest_path));
                }
                mounts.push(m);
            }
            "--name" => {
                i += 1;
                name = Some(require_arg(args, i, "--name")?.to_string());
            }
            "--rootfs" => {
                i += 1;
                rootfs = PathBuf::from(require_arg(args, i, "--rootfs")?);
                rootfs_explicit = true;
            }
            "--rootfs-mode" => {
                i += 1;
                let mode = require_arg(args, i, "--rootfs-mode")?;
                if !matches!(mode, "auto" | "host" | "image") {
                    return Err(format!(
                        "invalid --rootfs-mode '{mode}' (expected auto, host, or image)"
                    ));
                }
                rootfs_mode = Some(mode.to_string());
            }
            "--persist" => {
                i += 1;
                let raw_name = require_arg(args, i, "--persist")?;
                let norm = raw_name.trim().to_ascii_lowercase();
                if !is_valid_session_name(&norm) {
                    return Err(format!(
                        "invalid --persist session name '{raw_name}' (must match [a-z0-9][a-z0-9._-]{{0,63}} without '..')"
                    ));
                }
                persist = Some(norm);
            }
            "--env" => {
                i += 1;
                let spec = require_arg(args, i, "--env")?;
                let (key, val) = spec
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env '{spec}' (expected KEY=VALUE)"))?;
                if !is_valid_env_key(key) {
                    return Err(format!(
                        "invalid environment variable name '{key}' in --env"
                    ));
                }
                if is_reserved_env_key(key) {
                    return Err(format!(
                        "environment variable '{key}' is reserved by gshell and cannot be overridden via --env"
                    ));
                }
                extra_env.insert(key.to_string(), val.to_string());
            }
            "--env-from" => {
                i += 1;
                let key = require_arg(args, i, "--env-from")?;
                if !is_valid_env_key(key) {
                    return Err(format!(
                        "invalid environment variable name '{key}' in --env-from"
                    ));
                }
                if is_reserved_env_key(key) {
                    return Err(format!(
                        "environment variable '{key}' is reserved by gshell and cannot be overridden via --env-from"
                    ));
                }
                let val = env::var(key)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        format!(
                            "--env-from variable '{key}' is not set or empty in host environment"
                        )
                    })?;
                extra_env.insert(key.to_string(), val);
            }
            "--orca-bot" => {
                orca_bot = true;
            }
            "--standalone" => {
                standalone = true;
            }
            "--dry-run" => {
                dry_run = true;
            }
            "--debug" => {
                debug = true;
            }
            "-h" | "--help" => return Err(usage_text()),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag for `gshell run`: {flag}"));
            }
            _ => {
                command.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }

    if git_parent_repo.is_none()
        && let Some(raw) = env::var("GSHELL_GIT_PARENT_REPO")
            .ok()
            .filter(|v| !v.trim().is_empty())
    {
        git_parent_repo = Some(
            GitParentRepoMount::parse(&raw)
                .map_err(|e| format!("invalid GSHELL_GIT_PARENT_REPO '{raw}': {e}"))?,
        );
    }

    if persist.is_some() && standalone {
        return Err("--persist requires gshelld (incompatible with --standalone)".to_string());
    }

    if command.is_empty() {
        if let Some(ref a) = agent {
            command.push(a.binary_name());
        } else {
            return Err(
                "`gshell run` requires a command to execute inside the sandbox".to_string(),
            );
        }
    }

    Ok(CliCommand::Run(RunOptions {
        policy_path,
        policy_overlays,
        no_overlays,
        workdir,
        mirror_workdir,
        git_parent_repo,
        agent,
        agents_dir,
        agent_dot,
        mounts,
        name,
        rootfs,
        rootfs_explicit,
        rootfs_mode,
        persist,
        orca_bot,
        standalone,
        dry_run,
        debug,
        extra_env,
        command,
    }))
}

/// Parses `gshell ps [--json]`.
///
/// Rejects unknown flags with a clear diagnostic error.
fn parse_ps(args: &[String]) -> Result<CliCommand, String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => return Err(format!("unknown argument for `gshell ps`: {other}")),
        }
    }
    Ok(CliCommand::Ps { json })
}

/// Parses `gshell stop <sandbox_id>`.
///
/// Requires exactly one non-empty sandbox identifier.
fn parse_stop(args: &[String]) -> Result<CliCommand, String> {
    if args.len() != 1 || args[0].starts_with('-') {
        return Err("Usage: gshell stop <sandbox_id>".to_string());
    }
    Ok(CliCommand::Stop {
        sandbox_id: args[0].clone(),
    })
}

/// Parses `gshell clean [--max-age-hours <n>] [--all] [--json]` (aliases: `cleanup`, `prune`).
///
/// Deletes all exited, stopped, and dead-PID sandboxes by default (`all = true`).
/// Passing `--max-age-hours <n>` without `--all` enables age-filtered reaping.
fn parse_clean(args: &[String]) -> Result<CliCommand, String> {
    let mut max_age_hours = 24u64;
    let mut max_age_explicit = false;
    let mut all_explicit = false;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max-age-hours" => {
                i += 1;
                let raw = require_arg(args, i, "--max-age-hours")?;
                max_age_hours = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-age-hours value: {raw}"))?;
                max_age_explicit = true;
            }
            "--all" => all_explicit = true,
            "--json" => json = true,
            other => return Err(format!("unknown argument for `gshell clean`: {other}")),
        }
        i += 1;
    }
    let all = all_explicit || !max_age_explicit;
    Ok(CliCommand::Clean {
        max_age_hours,
        all,
        json,
    })
}

/// Parses `gshell logs [--sandbox <id>] [--limit <n>] [--json]`.
///
/// Defaults `--limit` to 100 events when omitted.
fn parse_logs(args: &[String]) -> Result<CliCommand, String> {
    let mut sandbox: Option<String> = None;
    let mut limit = 100usize;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sandbox" => {
                i += 1;
                sandbox = Some(require_arg(args, i, "--sandbox")?.to_string());
            }
            "--limit" => {
                i += 1;
                let raw = require_arg(args, i, "--limit")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit value: {raw}"))?;
            }
            "--json" => json = true,
            other => return Err(format!("unknown argument for `gshell logs`: {other}")),
        }
        i += 1;
    }
    Ok(CliCommand::Logs {
        sandbox,
        limit,
        json,
    })
}

/// Parses `gshell policy lint [<policy.yaml>] [--json]`.
///
/// Uses [`default_policy_path`] when no explicit policy file argument is given.
fn parse_policy(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() || args[0] != "lint" {
        return Err(
            "Usage: gshell policy lint [<policy.yaml>] [--overlay <path>...] [--no-overlays] [--json]"
                .to_string(),
        );
    }
    let mut policy_path = default_policy_path();
    let mut policy_overlays: Vec<PathBuf> = Vec::new();
    let mut no_overlays = false;
    let mut json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--overlay" => {
                i += 1;
                policy_overlays.push(PathBuf::from(require_arg(args, i, "--overlay")?));
            }
            "--no-overlays" => no_overlays = true,
            "--json" => json = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown argument for `gshell policy lint`: {flag}"));
            }
            path => policy_path = PathBuf::from(path),
        }
        i += 1;
    }
    Ok(CliCommand::PolicyLint {
        policy_path,
        policy_overlays,
        no_overlays,
        json,
    })
}

/// Parses `gshell tools list|verify|sync|install ...`.
///
/// Resolves default manifest, rootfs, and architecture when flags are omitted.
fn parse_tools(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Err("Usage: gshell tools <list|verify|sync|install> [options]".to_string());
    }
    let action = args[0].as_str();
    let mut manifest = default_tools_manifest_path();
    let mut overlays: Vec<PathBuf> = Vec::new();
    let mut no_overlays = false;
    let mut rootfs_opt: Option<PathBuf> = None;
    let mut arch = default_host_arch();
    let mut agents: Vec<AgentKind> = Vec::new();
    let mut agents_dir = default_agents_dir();
    let mut dry_run = false;
    let mut positional: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                i += 1;
                manifest = PathBuf::from(require_arg(args, i, "--manifest")?);
            }
            "--overlay" => {
                i += 1;
                overlays.push(PathBuf::from(require_arg(args, i, "--overlay")?));
            }
            "--no-overlays" => no_overlays = true,
            "--rootfs" => {
                i += 1;
                rootfs_opt = Some(PathBuf::from(require_arg(args, i, "--rootfs")?));
            }
            "--arch" => {
                i += 1;
                arch = require_arg(args, i, "--arch")?.to_string();
            }
            "--agents" => {
                i += 1;
                for a in AgentKind::parse_csv(require_arg(args, i, "--agents")?)? {
                    if !agents.contains(&a) {
                        agents.push(a);
                    }
                }
            }
            "--agent" => {
                i += 1;
                let a = AgentKind::parse(require_arg(args, i, "--agent")?)?;
                if !agents.contains(&a) {
                    agents.push(a);
                }
            }
            "--agents-dir" => {
                i += 1;
                agents_dir = PathBuf::from(require_arg(args, i, "--agents-dir")?);
            }
            "--dry-run" => dry_run = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag for `gshell tools`: {flag}"));
            }
            val => {
                if positional.is_some() {
                    return Err(format!("unexpected positional argument: {val}"));
                }
                positional = Some(val.to_string());
            }
        }
        i += 1;
    }

    match action {
        "list" => {
            if positional.is_some() {
                return Err("`gshell tools list` takes no positional arguments".to_string());
            }
            Ok(CliCommand::Tools(ToolsCommand::List {
                manifest,
                overlays,
                no_overlays,
            }))
        }
        "verify" => Ok(CliCommand::Tools(ToolsCommand::Verify {
            manifest,
            overlays,
            no_overlays,
            rootfs: rootfs_opt,
            arch,
            agents,
            agents_dir,
        })),
        "sync" => Ok(CliCommand::Tools(ToolsCommand::Sync {
            manifest,
            overlays,
            no_overlays,
            rootfs: rootfs_opt.unwrap_or_else(default_rootfs_dir),
            arch,
            agents,
            agents_dir,
        })),
        "install" => Ok(CliCommand::Tools(ToolsCommand::Install {
            tool: positional,
            manifest,
            overlays,
            no_overlays,
            rootfs: rootfs_opt.unwrap_or_else(default_rootfs_dir),
            arch,
            agents,
            agents_dir,
            dry_run,
        })),
        other => Err(format!("unknown `gshell tools` subcommand: {other}")),
    }
}

/// Parses `gshell rootfs pull|build ...`.
///
/// Shares `--manifest`, `--rootfs`, `--arch`, and `--dry-run` handling across actions.
fn parse_rootfs(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Err("Usage: gshell rootfs <pull|build> [options]".to_string());
    }
    let action = args[0].as_str();
    let mut manifest = default_tools_manifest_path();
    let mut rootfs = default_rootfs_dir();
    let mut arch = default_host_arch();
    let mut agents: Vec<AgentKind> = Vec::new();
    let mut agents_dir = default_agents_dir();
    let mut dry_run = false;

    let mut overlays: Vec<PathBuf> = Vec::new();
    let mut no_overlays = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                i += 1;
                manifest = PathBuf::from(require_arg(args, i, "--manifest")?);
            }
            "--overlay" => {
                i += 1;
                overlays.push(PathBuf::from(require_arg(args, i, "--overlay")?));
            }
            "--no-overlays" => no_overlays = true,
            "--rootfs" => {
                i += 1;
                rootfs = PathBuf::from(require_arg(args, i, "--rootfs")?);
            }
            "--arch" => {
                i += 1;
                arch = require_arg(args, i, "--arch")?.to_string();
            }
            "--agents" => {
                i += 1;
                for a in AgentKind::parse_csv(require_arg(args, i, "--agents")?)? {
                    if !agents.contains(&a) {
                        agents.push(a);
                    }
                }
            }
            "--agent" => {
                i += 1;
                let a = AgentKind::parse(require_arg(args, i, "--agent")?)?;
                if !agents.contains(&a) {
                    agents.push(a);
                }
            }
            "--agents-dir" => {
                i += 1;
                agents_dir = PathBuf::from(require_arg(args, i, "--agents-dir")?);
            }
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown flag for `gshell rootfs`: {other}")),
        }
        i += 1;
    }

    match action {
        "pull" => Ok(CliCommand::Rootfs(RootfsCommand::Pull {
            manifest,
            overlays,
            no_overlays,
            rootfs,
            arch,
            dry_run,
        })),
        "build" => Ok(CliCommand::Rootfs(RootfsCommand::Build {
            manifest,
            overlays,
            no_overlays,
            rootfs,
            arch,
            agents,
            agents_dir,
            dry_run,
        })),
        other => Err(format!("unknown `gshell rootfs` subcommand: {other}")),
    }
}

/// Parses `gshell sandbox register --policy <path> --workdir <dir> [--agent <name>] [--name <name>] --secret-file <path> [--json]`.
///
/// Requires `--secret-file` so generated sandbox secrets are written `0600` and
/// never printed to stdout or stderr.
fn parse_sandbox(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() || args[0] != "register" {
        return Err(
            "Usage: gshell sandbox register --policy <path> --workdir <dir> [--agent <name>] [--name <name>] --secret-file <path> [--json]"
                .to_string(),
        );
    }
    let mut policy_path: Option<PathBuf> = None;
    let mut policy_overlays: Vec<PathBuf> = Vec::new();
    let mut no_overlays = false;
    let mut workdir: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut secret_file: Option<PathBuf> = None;
    let mut agent: Option<AgentKind> = None;
    let mut json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                i += 1;
                policy_path = Some(PathBuf::from(require_arg(args, i, "--policy")?));
            }
            "--overlay" => {
                i += 1;
                policy_overlays.push(PathBuf::from(require_arg(args, i, "--overlay")?));
            }
            "--no-overlays" => no_overlays = true,
            "--workdir" => {
                i += 1;
                workdir = Some(PathBuf::from(require_arg(args, i, "--workdir")?));
            }
            "--agent" => {
                i += 1;
                agent = Some(AgentKind::parse(require_arg(args, i, "--agent")?)?);
            }
            "--name" => {
                i += 1;
                name = Some(require_arg(args, i, "--name")?.to_string());
            }
            "--secret-file" => {
                i += 1;
                secret_file = Some(PathBuf::from(require_arg(args, i, "--secret-file")?));
            }
            "--json" => json = true,
            other => {
                return Err(format!(
                    "unknown argument for `gshell sandbox register`: {other}"
                ));
            }
        }
        i += 1;
    }

    let policy_path = policy_path
        .ok_or_else(|| "`gshell sandbox register` requires --policy <path>".to_string())?;
    let workdir =
        workdir.ok_or_else(|| "`gshell sandbox register` requires --workdir <dir>".to_string())?;
    let secret_file = secret_file
        .ok_or_else(|| "`gshell sandbox register` requires --secret-file <path>".to_string())?;

    Ok(CliCommand::SandboxRegister {
        policy_path,
        policy_overlays,
        no_overlays,
        workdir,
        name,
        secret_file,
        agent,
        json,
    })
}

/// Parses `gshell daemon start|stop|status|reload`.
///
/// Rejects missing or extra arguments with usage guidance.
fn parse_daemon(args: &[String]) -> Result<CliCommand, String> {
    if args.len() != 1 {
        return Err("Usage: gshell daemon <start|stop|status|reload>".to_string());
    }
    match args[0].as_str() {
        "start" => Ok(CliCommand::Daemon(DaemonAction::Start)),
        "stop" => Ok(CliCommand::Daemon(DaemonAction::Stop)),
        "status" => Ok(CliCommand::Daemon(DaemonAction::Status)),
        "reload" => Ok(CliCommand::Daemon(DaemonAction::Reload)),
        other => Err(format!("unknown `gshell daemon` action: {other}")),
    }
}

/// Parses `gshell upgrade [--outdated|--all] [--sandbox <id>] [--session <name>] [--restart-sessions] [--stop-standalone] [--dry-run] [--json]`.
fn parse_upgrade(args: &[String]) -> Result<CliCommand, String> {
    let mut opts = UpgradeOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--outdated" => {
                opts.outdated = true;
                i += 1;
            }
            "--all" => {
                opts.all = true;
                i += 1;
            }
            "--sandbox" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("`--sandbox` requires a sandbox ID".to_string());
                };
                if val.trim().is_empty() {
                    return Err("`--sandbox` must not be empty".to_string());
                }
                opts.sandbox = Some(val.trim().to_string());
                i += 2;
            }
            "--session" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("`--session` requires a session name".to_string());
                };
                let norm = val.trim().to_ascii_lowercase();
                if !is_valid_session_name(&norm) {
                    return Err(format!("invalid session name '{val}'"));
                }
                opts.session = Some(norm);
                i += 2;
            }
            "--restart-sessions" => {
                opts.restart_sessions = true;
                i += 1;
            }
            "--stop-standalone" => {
                opts.stop_standalone = true;
                i += 1;
            }
            "--dry-run" => {
                opts.dry_run = true;
                i += 1;
            }
            "--json" => {
                opts.json = true;
                i += 1;
            }
            other => return Err(format!("unknown flag for `gshell upgrade`: {other}")),
        }
    }
    if opts.outdated && opts.all {
        return Err("`--outdated` and `--all` are mutually exclusive".to_string());
    }
    if !opts.all && opts.sandbox.is_none() && opts.session.is_none() {
        opts.outdated = true;
    }
    Ok(CliCommand::Upgrade(opts))
}

/// Parses `gshell mcp list|enable|disable|isolate|sync ...`.
fn parse_mcp(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Err("Usage: gshell mcp <list|enable|disable|isolate|sync> [options]".to_string());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    match action {
        "list" => {
            let mut policy_path = default_policy_path();
            let mut policy_overlays = Vec::new();
            let mut no_overlays = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--policy" => {
                        i += 1;
                        policy_path = PathBuf::from(require_arg(rest, i, "--policy")?);
                    }
                    "--overlay" => {
                        i += 1;
                        policy_overlays.push(PathBuf::from(require_arg(rest, i, "--overlay")?));
                    }
                    "--no-overlays" => no_overlays = true,
                    "--json" => json = true,
                    other => {
                        return Err(format!("unknown argument for `gshell mcp list`: {other}"));
                    }
                }
                i += 1;
            }
            Ok(CliCommand::Mcp(McpCommand::List {
                policy_path,
                policy_overlays,
                no_overlays,
                json,
            }))
        }
        "enable" => {
            let mut name: Option<String> = None;
            let mut agents = Vec::new();
            let mut no_sync = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--agents" => {
                        i += 1;
                        for item in require_arg(rest, i, "--agents")?.split(',') {
                            let parsed = AgentKind::parse(item.trim())?;
                            if !agents.contains(&parsed) {
                                agents.push(parsed);
                            }
                        }
                    }
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown argument for `gshell mcp enable`: {flag}"));
                    }
                    val => {
                        if name.is_some() {
                            return Err(
                                "`gshell mcp enable` accepts exactly one server name".to_string()
                            );
                        }
                        name = Some(val.to_string());
                    }
                }
                i += 1;
            }
            let server_name = name.ok_or_else(|| {
                "Usage: gshell mcp enable <name> [--agents <csv>] [--no-sync] [--json]".to_string()
            })?;
            Ok(CliCommand::Mcp(McpCommand::Enable {
                name: server_name,
                agents,
                no_sync,
                json,
            }))
        }
        "disable" => {
            let mut name: Option<String> = None;
            let mut no_sync = false;
            let mut json = false;
            for arg in rest {
                match arg.as_str() {
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown argument for `gshell mcp disable`: {flag}"));
                    }
                    val => {
                        if name.is_some() {
                            return Err(
                                "`gshell mcp disable` accepts exactly one server name".to_string()
                            );
                        }
                        name = Some(val.to_string());
                    }
                }
            }
            let server_name = name.ok_or_else(|| {
                "Usage: gshell mcp disable <name> [--no-sync] [--json]".to_string()
            })?;
            Ok(CliCommand::Mcp(McpCommand::Disable {
                name: server_name,
                no_sync,
                json,
            }))
        }
        "isolate" => {
            let mut name: Option<String> = None;
            let mut mode: Option<McpIsolationMode> = None;
            let mut compatibility: Option<String> = None;
            let mut fs_ro: Vec<String> = Vec::new();
            let mut fs_rw: Vec<String> = Vec::new();
            let mut allow_loopback: Option<bool> = None;
            let mut allow_network: Option<bool> = None;
            let mut allow_tcp_ports: Vec<u16> = Vec::new();
            let mut allow_tools: Vec<String> = Vec::new();
            let mut deny_tools: Vec<String> = Vec::new();
            let mut reset = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--mode" => {
                        i += 1;
                        mode = Some(McpIsolationMode::parse(require_arg(rest, i, "--mode")?)?);
                    }
                    "--compatibility" => {
                        i += 1;
                        let val = require_arg(rest, i, "--compatibility")?;
                        if !matches!(val, "best_effort" | "hard_requirement") {
                            return Err(format!(
                                "invalid --compatibility '{val}' (expected 'best_effort' or 'hard_requirement')"
                            ));
                        }
                        compatibility = Some(val.to_string());
                    }
                    "--fs-ro" => {
                        i += 1;
                        fs_ro.push(require_arg(rest, i, "--fs-ro")?.to_string());
                    }
                    "--fs-rw" => {
                        i += 1;
                        fs_rw.push(require_arg(rest, i, "--fs-rw")?.to_string());
                    }
                    "--allow-loopback" => {
                        i += 1;
                        allow_loopback = Some(parse_bool_flag(
                            "--allow-loopback",
                            require_arg(rest, i, "--allow-loopback")?,
                        )?);
                    }
                    "--allow-network" => {
                        i += 1;
                        allow_network = Some(parse_bool_flag(
                            "--allow-network",
                            require_arg(rest, i, "--allow-network")?,
                        )?);
                    }
                    "--allow-tcp-port" => {
                        i += 1;
                        let raw = require_arg(rest, i, "--allow-tcp-port")?;
                        let port = raw.parse::<u16>().map_err(|_| {
                            format!("invalid --allow-tcp-port '{raw}' (expected 1..=65535)")
                        })?;
                        if port == 0 {
                            return Err("--allow-tcp-port must be 1..=65535".to_string());
                        }
                        if !allow_tcp_ports.contains(&port) {
                            allow_tcp_ports.push(port);
                        }
                    }
                    "--allow-tool" => {
                        i += 1;
                        allow_tools.push(require_arg(rest, i, "--allow-tool")?.to_string());
                    }
                    "--deny-tool" => {
                        i += 1;
                        deny_tools.push(require_arg(rest, i, "--deny-tool")?.to_string());
                    }
                    "--reset" => reset = true,
                    "--json" => json = true,
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown argument for `gshell mcp isolate`: {flag}"));
                    }
                    val => {
                        if name.is_some() {
                            return Err(
                                "`gshell mcp isolate` accepts exactly one server name".to_string()
                            );
                        }
                        name = Some(val.to_string());
                    }
                }
                i += 1;
            }
            let server_name = name.ok_or_else(|| {
                "Usage: gshell mcp isolate <name> [--mode <host|os>] [--compatibility <best_effort|hard_requirement>] [--fs-ro <path>...] [--fs-rw <path>...] [--allow-loopback <true|false>] [--allow-network <true|false>] [--allow-tcp-port <port>...] [--allow-tool <glob>...] [--deny-tool <glob>...] [--reset] [--json]".to_string()
            })?;
            let has_option = mode.is_some()
                || compatibility.is_some()
                || !fs_ro.is_empty()
                || !fs_rw.is_empty()
                || allow_loopback.is_some()
                || allow_network.is_some()
                || !allow_tcp_ports.is_empty()
                || !allow_tools.is_empty()
                || !deny_tools.is_empty();
            if !reset && !has_option {
                return Err(
                    "`gshell mcp isolate` requires --reset or at least one isolation/tool option"
                        .to_string(),
                );
            }
            Ok(CliCommand::Mcp(McpCommand::Isolate {
                name: server_name,
                mode,
                compatibility,
                fs_ro,
                fs_rw,
                allow_loopback,
                allow_network,
                allow_tcp_ports,
                allow_tools,
                deny_tools,
                reset,
                json,
            }))
        }
        "sync" => {
            let mut policy_path = default_policy_path();
            let mut policy_overlays = Vec::new();
            let mut no_overlays = false;
            let mut agents = Vec::new();
            let mut target_homes = Vec::new();
            let mut all = false;
            let mut force = false;
            let mut dry_run = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--policy" => {
                        i += 1;
                        policy_path = PathBuf::from(require_arg(rest, i, "--policy")?);
                    }
                    "--overlay" => {
                        i += 1;
                        policy_overlays.push(PathBuf::from(require_arg(rest, i, "--overlay")?));
                    }
                    "--no-overlays" => no_overlays = true,
                    "--agents" => {
                        i += 1;
                        for item in require_arg(rest, i, "--agents")?.split(',') {
                            let parsed = AgentKind::parse(item.trim())?;
                            if !agents.contains(&parsed) {
                                agents.push(parsed);
                            }
                        }
                    }
                    "--target-home" => {
                        i += 1;
                        target_homes.push(expand_tilde_path(require_arg(
                            rest,
                            i,
                            "--target-home",
                        )?)?);
                    }
                    "--all" => all = true,
                    "--force" => force = true,
                    "--dry-run" => dry_run = true,
                    "--json" => json = true,
                    other => {
                        return Err(format!("unknown argument for `gshell mcp sync`: {other}"));
                    }
                }
                i += 1;
            }
            if agents.is_empty() {
                agents = AgentKind::all_registered();
            }
            Ok(CliCommand::Mcp(McpCommand::Sync {
                policy_path,
                policy_overlays,
                no_overlays,
                agents,
                target_homes,
                all,
                force,
                dry_run,
                json,
            }))
        }
        other => Err(format!("unknown `gshell mcp` action: {other}")),
    }
}

/// Parses `gshell harness list [--json]`.
fn parse_harness(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() || args[0] != "list" {
        return Err("Usage: gshell harness list [--json]".to_string());
    }
    let mut json = false;
    for arg in &args[1..] {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                return Err(format!(
                    "unknown argument for `gshell harness list`: {other}"
                ));
            }
        }
    }
    Ok(CliCommand::Harness(HarnessCommand::List { json }))
}

/// Parses `gshell plugin ...`.
fn parse_plugin(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Err("Usage: gshell plugin <marketplace|list|info|validate|build|install|uninstall|enable|disable> [options]".to_string());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    match action {
        "marketplace" => {
            if rest.is_empty() {
                return Err(
                    "Usage: gshell plugin marketplace <list|add|update|remove> [options]"
                        .to_string(),
                );
            }
            let sub = rest[0].as_str();
            let srest = &rest[1..];
            match sub {
                "list" => {
                    let mut json = false;
                    for a in srest {
                        match a.as_str() {
                            "--json" => json = true,
                            other => {
                                return Err(format!(
                                    "unknown flag for `plugin marketplace list`: {other}"
                                ));
                            }
                        }
                    }
                    Ok(CliCommand::Plugin(PluginCommand::Marketplace(
                        MarketplaceCommand::List { json },
                    )))
                }
                "add" => {
                    let mut source: Option<String> = None;
                    let mut alias: Option<String> = None;
                    let mut pinned_ref: Option<String> = None;
                    let mut json = false;
                    let mut i = 0;
                    while i < srest.len() {
                        match srest[i].as_str() {
                            "--name" => {
                                i += 1;
                                alias = Some(require_arg(srest, i, "--name")?.to_string());
                            }
                            "--ref" => {
                                i += 1;
                                pinned_ref = Some(require_arg(srest, i, "--ref")?.to_string());
                            }
                            "--json" => json = true,
                            f if f.starts_with('-') => {
                                return Err(format!(
                                    "unknown flag for `plugin marketplace add`: {f}"
                                ));
                            }
                            val => {
                                if source.is_some() {
                                    return Err(
                                        "`plugin marketplace add` accepts one source".to_string()
                                    );
                                }
                                source = Some(val.to_string());
                            }
                        }
                        i += 1;
                    }
                    let source = source.ok_or_else(|| "Usage: gshell plugin marketplace add <source> [--name <alias>] [--ref <sha|tag>] [--json]".to_string())?;
                    Ok(CliCommand::Plugin(PluginCommand::Marketplace(
                        MarketplaceCommand::Add {
                            source,
                            alias,
                            pinned_ref,
                            json,
                        },
                    )))
                }
                "update" => {
                    let mut name: Option<String> = None;
                    let mut json = false;
                    for a in srest {
                        match a.as_str() {
                            "--json" => json = true,
                            f if f.starts_with('-') => {
                                return Err(format!(
                                    "unknown flag for `plugin marketplace update`: {f}"
                                ));
                            }
                            val => {
                                if name.is_some() {
                                    return Err(
                                        "`plugin marketplace update` accepts at most one name"
                                            .to_string(),
                                    );
                                }
                                name = Some(val.to_string());
                            }
                        }
                    }
                    Ok(CliCommand::Plugin(PluginCommand::Marketplace(
                        MarketplaceCommand::Update { name, json },
                    )))
                }
                "remove" => {
                    let mut name: Option<String> = None;
                    let mut json = false;
                    for a in srest {
                        match a.as_str() {
                            "--json" => json = true,
                            f if f.starts_with('-') => {
                                return Err(format!(
                                    "unknown flag for `plugin marketplace remove`: {f}"
                                ));
                            }
                            val => {
                                if name.is_some() {
                                    return Err(
                                        "`plugin marketplace remove` accepts one name".to_string()
                                    );
                                }
                                name = Some(val.to_string());
                            }
                        }
                    }
                    let name = name.ok_or_else(|| {
                        "Usage: gshell plugin marketplace remove <name> [--json]".to_string()
                    })?;
                    Ok(CliCommand::Plugin(PluginCommand::Marketplace(
                        MarketplaceCommand::Remove { name, json },
                    )))
                }
                other => Err(format!("unknown `plugin marketplace` action: {other}")),
            }
        }
        "list" => {
            let mut available = false;
            let mut installed = false;
            let mut marketplace: Option<String> = None;
            let mut kind: Option<PluginKind> = None;
            let mut category: Option<String> = None;
            let mut platform: Option<HostPlatform> = None;
            let mut arch: Option<PluginArch> = None;
            let mut tag: Option<String> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--available" => available = true,
                    "--installed" => installed = true,
                    "--marketplace" => {
                        i += 1;
                        marketplace = Some(require_arg(rest, i, "--marketplace")?.to_string());
                    }
                    "--kind" => {
                        i += 1;
                        kind = Some(PluginKind::parse(require_arg(rest, i, "--kind")?)?);
                    }
                    "--category" => {
                        i += 1;
                        category = Some(require_arg(rest, i, "--category")?.to_string());
                    }
                    "--platform" => {
                        i += 1;
                        platform = Some(HostPlatform::parse(require_arg(rest, i, "--platform")?)?);
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(PluginArch::parse(require_arg(rest, i, "--arch")?)?);
                    }
                    "--tag" => {
                        i += 1;
                        tag = Some(require_arg(rest, i, "--tag")?.to_string());
                    }
                    "--json" => json = true,
                    other => {
                        return Err(format!(
                            "unknown argument for `gshell plugin list`: {other}"
                        ));
                    }
                }
                i += 1;
            }
            if !available && !installed {
                available = true;
            }
            Ok(CliCommand::Plugin(PluginCommand::List {
                available,
                installed,
                marketplace,
                kind,
                category,
                platform,
                arch,
                tag,
                json,
            }))
        }
        "info" => {
            let mut spec: Option<String> = None;
            let mut platform: Option<HostPlatform> = None;
            let mut arch: Option<PluginArch> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--platform" => {
                        i += 1;
                        platform = Some(HostPlatform::parse(require_arg(rest, i, "--platform")?)?);
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(PluginArch::parse(require_arg(rest, i, "--arch")?)?);
                    }
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin info`: {f}"));
                    }
                    val => {
                        if spec.is_some() {
                            return Err("`plugin info` accepts one plugin spec".to_string());
                        }
                        spec = Some(val.to_string());
                    }
                }
                i += 1;
            }
            let spec = spec.ok_or_else(|| "Usage: gshell plugin info <name[@marketplace]|path> [--platform <os>] [--arch <amd64|arm64>] [--json]".to_string())?;
            Ok(CliCommand::Plugin(PluginCommand::Info {
                spec,
                platform,
                arch,
                json,
            }))
        }
        "validate" => {
            let mut paths = Vec::new();
            let mut json = false;
            for a in rest {
                match a.as_str() {
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin validate`: {f}"));
                    }
                    val => paths.push(expand_tilde_path(val)?),
                }
            }
            if paths.is_empty() {
                return Err("Usage: gshell plugin validate <path>... [--json]".to_string());
            }
            Ok(CliCommand::Plugin(PluginCommand::Validate { paths, json }))
        }
        "build" => {
            let mut sources = Vec::new();
            let mut all = false;
            let mut out_dir = PathBuf::from("dist/plugins");
            let mut targets_raw: Option<String> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--all" => all = true,
                    "--out-dir" => {
                        i += 1;
                        out_dir = PathBuf::from(require_arg(rest, i, "--out-dir")?);
                    }
                    "--targets" => {
                        i += 1;
                        targets_raw = Some(require_arg(rest, i, "--targets")?.to_string());
                    }
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin build`: {f}"));
                    }
                    val => sources.push(val.to_string()),
                }
                i += 1;
            }
            let targets = penguin_sandbox_core::plugin::parse_targets_csv(targets_raw.as_deref())?;
            Ok(CliCommand::Plugin(PluginCommand::Build {
                sources,
                all,
                out_dir,
                targets,
                json,
            }))
        }
        "install" => {
            let mut specs = Vec::new();
            let mut bin_dir: Option<PathBuf> = None;
            let mut platform: Option<HostPlatform> = None;
            let mut arch: Option<PluginArch> = None;
            let mut force_platform = false;
            let mut no_sync = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bin-dir" => {
                        i += 1;
                        bin_dir = Some(expand_tilde_path(require_arg(rest, i, "--bin-dir")?)?);
                    }
                    "--platform" => {
                        i += 1;
                        platform = Some(HostPlatform::parse(require_arg(rest, i, "--platform")?)?);
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(PluginArch::parse(require_arg(rest, i, "--arch")?)?);
                    }
                    "--force-platform" => force_platform = true,
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin install`: {f}"));
                    }
                    val => specs.push(val.to_string()),
                }
                i += 1;
            }
            if specs.is_empty() {
                return Err("Usage: gshell plugin install <name[@marketplace]|path|archive>... [--bin-dir <dir>] [--platform <os>] [--arch <amd64|arm64>] [--force-platform] [--no-sync] [--json]".to_string());
            }
            Ok(CliCommand::Plugin(PluginCommand::Install {
                specs,
                bin_dir,
                platform,
                arch,
                force_platform,
                no_sync,
                json,
            }))
        }
        "uninstall" => {
            let mut names = Vec::new();
            let mut bin_dir: Option<PathBuf> = None;
            let mut force = false;
            let mut no_sync = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bin-dir" => {
                        i += 1;
                        bin_dir = Some(expand_tilde_path(require_arg(rest, i, "--bin-dir")?)?);
                    }
                    "--force" => force = true,
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin uninstall`: {f}"));
                    }
                    val => names.push(val.to_string()),
                }
                i += 1;
            }
            if names.is_empty() {
                return Err("Usage: gshell plugin uninstall <name>... [--bin-dir <dir>] [--force] [--no-sync] [--json]".to_string());
            }
            Ok(CliCommand::Plugin(PluginCommand::Uninstall {
                names,
                bin_dir,
                force,
                no_sync,
                json,
            }))
        }
        "enable" => {
            let mut name: Option<String> = None;
            let mut bin_dir: Option<PathBuf> = None;
            let mut platform: Option<HostPlatform> = None;
            let mut arch: Option<PluginArch> = None;
            let mut no_sync = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bin-dir" => {
                        i += 1;
                        bin_dir = Some(expand_tilde_path(require_arg(rest, i, "--bin-dir")?)?);
                    }
                    "--platform" => {
                        i += 1;
                        platform = Some(HostPlatform::parse(require_arg(rest, i, "--platform")?)?);
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(PluginArch::parse(require_arg(rest, i, "--arch")?)?);
                    }
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin enable`: {f}"));
                    }
                    val => {
                        if name.is_some() {
                            return Err("`plugin enable` accepts one plugin name".to_string());
                        }
                        name = Some(val.to_string());
                    }
                }
                i += 1;
            }
            let name = name.ok_or_else(|| "Usage: gshell plugin enable <name> [--bin-dir <dir>] [--platform <os>] [--arch <amd64|arm64>] [--no-sync] [--json]".to_string())?;
            Ok(CliCommand::Plugin(PluginCommand::Enable {
                name,
                bin_dir,
                platform,
                arch,
                no_sync,
                json,
            }))
        }
        "disable" => {
            let mut name: Option<String> = None;
            let mut bin_dir: Option<PathBuf> = None;
            let mut no_sync = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bin-dir" => {
                        i += 1;
                        bin_dir = Some(expand_tilde_path(require_arg(rest, i, "--bin-dir")?)?);
                    }
                    "--no-sync" => no_sync = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `plugin disable`: {f}"));
                    }
                    val => {
                        if name.is_some() {
                            return Err("`plugin disable` accepts one plugin name".to_string());
                        }
                        name = Some(val.to_string());
                    }
                }
                i += 1;
            }
            let name = name.ok_or_else(|| {
                "Usage: gshell plugin disable <name> [--bin-dir <dir>] [--no-sync] [--json]"
                    .to_string()
            })?;
            Ok(CliCommand::Plugin(PluginCommand::Disable {
                name,
                bin_dir,
                no_sync,
                json,
            }))
        }
        other => Err(format!("unknown `gshell plugin` action: {other}")),
    }
}

/// Parses `gshell doctor [--json]`.
///
/// Rejects unexpected flags.
fn parse_doctor(args: &[String]) -> Result<CliCommand, String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => return Err(format!("unknown argument for `gshell doctor`: {other}")),
        }
    }
    Ok(CliCommand::Doctor { json })
}

/// Parses internal `__exec-runsc [--landlock-plan <path>] -- <runsc_bin> [args...]`.
///
/// Invoked by `runner.rs` inside `systemd-run --user --scope` so rootless userns
/// entry and Landlock enforcement happen directly before `execv(runsc)`.
fn parse_internal_exec_runsc(args: &[String]) -> Result<CliCommand, String> {
    let mut landlock_plan: Option<PathBuf> = None;
    let mut tail: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--landlock-plan" => {
                i += 1;
                landlock_plan = Some(PathBuf::from(require_arg(args, i, "--landlock-plan")?));
            }
            "--" => {
                tail.extend(args[i + 1..].iter().cloned());
                break;
            }
            other => {
                return Err(format!("unknown flag for `__exec-runsc`: {other}"));
            }
        }
        i += 1;
    }
    if tail.is_empty() {
        return Err("`__exec-runsc` requires `-- <runsc_bin> [args...]`".to_string());
    }
    let runsc_bin = PathBuf::from(tail.remove(0));
    Ok(CliCommand::InternalExecRunsc {
        landlock_plan,
        runsc_bin,
        runsc_args: tail,
    })
}

/// Parses `gshell session <ls|list|stop|restart|clean> [options]`.
fn parse_session(args: &[String]) -> Result<CliCommand, String> {
    let sub = args.first().map(String::as_str).ok_or_else(|| {
        "Usage: gshell session <ls|list|stop|restart|clean> [options]".to_string()
    })?;
    let rest = &args[1..];
    match sub {
        "ls" | "list" => {
            let mut json = false;
            for a in rest {
                match a.as_str() {
                    "--json" => json = true,
                    other => {
                        return Err(format!("unknown flag for `gshell session {sub}`: {other}"));
                    }
                }
            }
            Ok(CliCommand::Session(SessionCommand::List { json }))
        }
        "stop" => {
            let mut name: Option<String> = None;
            let mut all = false;
            let mut json = false;
            for a in rest {
                match a.as_str() {
                    "--all" => all = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `gshell session stop`: {f}"));
                    }
                    val => {
                        let norm = val.trim().to_ascii_lowercase();
                        if !is_valid_session_name(&norm) {
                            return Err(format!("invalid session name '{val}'"));
                        }
                        if name.is_some() {
                            return Err("`gshell session stop` accepts at most one session name"
                                .to_string());
                        }
                        name = Some(norm);
                    }
                }
            }
            if all == name.is_some() {
                return Err("Usage: gshell session stop <name> | --all [--json]".to_string());
            }
            Ok(CliCommand::Session(SessionCommand::Stop {
                name,
                all,
                json,
            }))
        }
        "restart" => {
            let mut name: Option<String> = None;
            let mut all = false;
            let mut outdated = false;
            let mut json = false;
            for a in rest {
                match a.as_str() {
                    "--all" => all = true,
                    "--outdated" => outdated = true,
                    "--json" => json = true,
                    f if f.starts_with('-') => {
                        return Err(format!("unknown flag for `gshell session restart`: {f}"));
                    }
                    val => {
                        let norm = val.trim().to_ascii_lowercase();
                        if !is_valid_session_name(&norm) {
                            return Err(format!("invalid session name '{val}'"));
                        }
                        if name.is_some() {
                            return Err(
                                "`gshell session restart` accepts at most one session name"
                                    .to_string(),
                            );
                        }
                        name = Some(norm);
                    }
                }
            }
            let modes = u8::from(name.is_some()) + u8::from(all) + u8::from(outdated);
            if modes != 1 {
                return Err(
                    "Usage: gshell session restart <name> | --all | --outdated [--json]"
                        .to_string(),
                );
            }
            Ok(CliCommand::Session(SessionCommand::Restart {
                name,
                all,
                outdated,
                json,
            }))
        }
        "clean" => {
            let mut json = false;
            for a in rest {
                match a.as_str() {
                    "--json" => json = true,
                    other => {
                        return Err(format!("unknown flag for `gshell session clean`: {other}"));
                    }
                }
            }
            Ok(CliCommand::Session(SessionCommand::Clean { json }))
        }
        other => Err(format!(
            "unknown `gshell session` subcommand '{other}' (expected ls, list, stop, restart, or clean)"
        )),
    }
}

/// Parses `gshell kube <list|ls|allow|readonly|deny|reset> [options]`.
fn parse_kube(args: &[String]) -> Result<CliCommand, String> {
    let sub = args.first().map(String::as_str).ok_or_else(|| {
        "Usage: gshell kube <list|ls|allow <pattern>|readonly <pattern>|deny <pattern>|reset> [--json]"
            .to_string()
    })?;
    let rest = &args[1..];
    match sub {
        "list" | "ls" => {
            let mut policy_path = default_policy_path();
            let mut policy_overlays: Vec<PathBuf> = Vec::new();
            let mut no_overlays = false;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--policy" => {
                        i += 1;
                        policy_path = PathBuf::from(require_arg(rest, i, "--policy")?);
                    }
                    "--overlay" => {
                        i += 1;
                        policy_overlays.push(PathBuf::from(require_arg(rest, i, "--overlay")?));
                    }
                    "--no-overlays" => no_overlays = true,
                    "--json" => json = true,
                    other => return Err(format!("unknown flag for `gshell kube {sub}`: {other}")),
                }
                i += 1;
            }
            Ok(CliCommand::Kube(KubeCommand::List {
                policy_path,
                policy_overlays,
                no_overlays,
                json,
            }))
        }
        "allow" | "readonly" | "deny" => {
            let mut pattern: Option<String> = None;
            let mut json = false;
            for a in rest {
                if a == "--json" {
                    json = true;
                } else if a.starts_with('-') {
                    return Err(format!("unknown flag for `gshell kube {sub}`: {a}"));
                } else if pattern.is_some() {
                    return Err(format!(
                        "`gshell kube {sub}` accepts exactly one context pattern"
                    ));
                } else {
                    pattern = Some(a.clone());
                }
            }
            let pat = pattern
                .ok_or_else(|| format!("Usage: gshell kube {sub} <context-or-glob> [--json]"))?;
            if !penguin_sandbox_core::policy::is_valid_kube_context_pattern(&pat) {
                return Err(format!(
                    "invalid kube context pattern '{pat}' (1..=256 chars, no whitespace/CR/LF/NUL)"
                ));
            }
            let cmd = match sub {
                "allow" => KubeCommand::Allow { pattern: pat, json },
                "readonly" => KubeCommand::ReadOnly { pattern: pat, json },
                _ => KubeCommand::Deny { pattern: pat, json },
            };
            Ok(CliCommand::Kube(cmd))
        }
        "reset" => {
            let mut json = false;
            for a in rest {
                if a == "--json" {
                    json = true;
                } else {
                    return Err(format!("unknown flag for `gshell kube reset`: {a}"));
                }
            }
            Ok(CliCommand::Kube(KubeCommand::Reset { json }))
        }
        other => Err(format!(
            "unknown `gshell kube` subcommand '{other}' (expected list, ls, allow, readonly, deny, or reset)"
        )),
    }
}

/// Parses a strict boolean flag value (`true` or `false`).
fn parse_bool_flag(flag: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!(
            "invalid {flag} value '{other}' (expected true or false)"
        )),
    }
}

/// Fetches a flag value at `idx`, failing loudly when missing.
///
/// Prevents silent defaults when a CLI option is passed without a value.
fn require_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// Returns a concise multi-line help string for `gshell`.
///
/// Displayed on `--help` or top-level parsing failures.
pub fn usage_text() -> String {
    [
        "gshell - gVisor / SentryDarwin agent sandbox CLI",
        "",
        "Usage:",
        "  gshell [--debug] run [--policy <path>] [--overlay <path>...] [--no-overlays] [--workdir <dir>] [--agent <claude|codex|agy|opencode>]",
        "             [--agents-dir <dir>] [--agent-dot <host:guest>]",
        "             [--mount <host:guest[:ro|:rw]>...] [--env KEY=VALUE] [--env-from KEY] [--name <name>] [--rootfs <dir>]",
        "             [--rootfs-mode <auto|host|image>] [--persist <name>] [--mirror-workdir] [--git-parent-repo <rw|ro|none>] [--orca-bot] [--standalone] [--dry-run] [--debug] [--] [<cmd> [args...]]",
        "  gshell ps [--json]",
        "  gshell stop <sandbox_id>",
        "  gshell session <ls|list|stop <name>|--all|clean> [--json]",
        "  gshell clean [--max-age-hours <n>] [--all] [--json]   (aliases: cleanup, prune; removes exited/stopped by default)",
        "  gshell logs [--sandbox <id>] [--limit <n>] [--json]",
        "  gshell policy lint [<policy.yaml>] [--overlay <path>...] [--no-overlays] [--json]",
        "  gshell tools <list|verify|sync|install> [<tool>] [--manifest <tools.yaml>]",
        "               [--overlay <path>...] [--no-overlays] [--rootfs <dir>] [--arch <amd64|arm64>]",
        "               [--agents <csv>] [--agent <name>] [--agents-dir <dir>] [--dry-run]",
        "  gshell rootfs <pull|build> [--manifest <tools.yaml>] [--overlay <path>...] [--no-overlays]",
        "                [--rootfs <dir>] [--arch <amd64|arm64>] [--agents <csv>] [--agent <name>]",
        "                [--agents-dir <dir>] [--dry-run]",
        "  gshell daemon <start|stop|status>",
        "  gshell mcp <list|enable|disable|isolate|sync> [options]",
        "  gshell kube <list|ls|allow <pattern>|readonly <pattern>|deny <pattern>|reset> [--json]",
        "  gshell plugin <marketplace|list|info|validate|build|install|uninstall|enable|disable> [options]",
        "  gshell harness list [--json]",
        "  gshell sandbox register --policy <path> [--overlay <path>...] [--no-overlays] --workdir <dir> [--agent <name>] [--name <name>] --secret-file <path> [--json]",
        "  gshell doctor [--json]",
        "  gshell healthcheck",
    ]
    .join("\n")
}

/// Resolves the path to a sibling binary (for example `gshelld`) or falls back to `PATH`.
///
/// Checks the directory of `std::env::current_exe()` first so workspace/target
/// builds resolve cleanly without requiring global installation.
pub fn find_companion_binary(name: &str) -> PathBuf {
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

/// Checks whether an executable `binary` exists on `PATH` or as an explicit path.
///
/// Returns its resolved `PathBuf` when found and executable.
pub fn find_executable_on_path(binary: &str) -> Option<PathBuf> {
    let p = Path::new(binary);
    if p.components().count() > 1 {
        return if p.is_file() {
            Some(p.to_path_buf())
        } else {
            None
        };
    }
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_clean_defaults_aliases_and_flags() {
        assert_eq!(
            parse_cli(["clean"].into_iter().map(String::from)).expect("clean"),
            CliCommand::Clean {
                max_age_hours: 24,
                all: true,
                json: false,
            }
        );
        assert_eq!(
            parse_cli(["cleanup", "--json"].into_iter().map(String::from)).expect("cleanup"),
            CliCommand::Clean {
                max_age_hours: 24,
                all: true,
                json: true,
            }
        );
        assert_eq!(
            parse_cli(["prune"].into_iter().map(String::from)).expect("prune"),
            CliCommand::Clean {
                max_age_hours: 24,
                all: true,
                json: false,
            }
        );
        assert_eq!(
            parse_cli(
                ["clean", "--max-age-hours", "12"]
                    .into_iter()
                    .map(String::from)
            )
            .expect("clean max-age"),
            CliCommand::Clean {
                max_age_hours: 12,
                all: false,
                json: false,
            }
        );
        assert_eq!(
            parse_cli(
                ["clean", "--max-age-hours", "12", "--all"]
                    .into_iter()
                    .map(String::from)
            )
            .expect("clean max-age all"),
            CliCommand::Clean {
                max_age_hours: 12,
                all: true,
                json: false,
            }
        );
    }
}
