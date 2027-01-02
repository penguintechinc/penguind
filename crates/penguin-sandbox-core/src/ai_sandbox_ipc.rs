//! Local Unix-domain-socket IPC client and wire types for `penguin-ai-sandbox`.
//!
//! Mirrors the JSON-lines protocol served by `penguin-ai-sandbox` without
//! pulling async runtimes or `penguin-proto` into `penguin-sandbox-core`.

use crate::flags::{
    FLAG_DISABLE_BINARY_CHECK, FLAG_DISABLE_GIT_CRED, FLAG_DISABLE_GIT_PARENT_MOUNT,
    FLAG_DISABLE_GIT_SIGN, FLAG_DISABLE_GUEST_LANDLOCK, FLAG_DISABLE_GUEST_USERNS,
    FLAG_DISABLE_HOST_ROOTFS, FLAG_DISABLE_KUBE_PROXY, FLAG_DISABLE_LANDLOCK,
    FLAG_DISABLE_MCP_GATEWAY, FLAG_DISABLE_MCP_ISOLATION, FLAG_DISABLE_ORCA_BOT_BRIDGE,
    FLAG_DISABLE_PERSISTENT_SESSIONS, FLAG_DISABLE_PLUGINS, FLAG_DISABLE_PTY,
    FLAG_DISABLE_SEATBELT, FLAG_DISABLE_SNI_CHECK, FLAG_DISABLE_VAULT_INJECTION, FeatureFlags,
};
use crate::policy::{
    BinaryRule, NetworkRule, PlaywrightPolicy, PolicyManifest, host_matches, normalize_host_str,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Maximum single-line IPC payload size accepted in either direction (1 MiB).
pub const MAX_AI_SANDBOX_IPC_LINE_BYTES: usize = 1_048_576;

/// Environment variable overriding the `penguin-ai-sandbox` Unix socket path.
pub const ENV_PENGUIN_AI_SANDBOX_SOCK: &str = "PENGUIN_AI_SANDBOX_SOCK";

/// Kill-switch key for live policy hot-reload (mirrors `penguin-ai-sandbox`).
const FLAG_DISABLE_HOT_RELOAD: &str = "gshell.disable-hot-reload";
/// Kill-switch key for automatic gVisor runtime installation (mirrors `penguin-ai-sandbox`).
const FLAG_DISABLE_AUTO_INSTALL: &str = "gshell.disable-auto-install";

fn default_true() -> bool {
    true
}

/// Resolves the default `penguin-ai-sandbox` IPC Unix socket path.
///
/// Precedence:
/// 1. `PENGUIN_AI_SANDBOX_SOCK` (when non-empty)
/// 2. `$RUNTIME_DIRECTORY/penguin-ai-sandbox/ipc.sock` (first `:`-separated entry, if absolute)
/// 3. `$XDG_RUNTIME_DIR/penguin-ai-sandbox/ipc.sock` (if absolute and present on disk)
/// 4. `/run/penguin-ai-sandbox/ipc.sock` (Linux) or `/var/run/penguin-ai-sandbox/ipc.sock` (macOS)
pub fn default_ai_sandbox_socket_path() -> PathBuf {
    resolve_ai_sandbox_socket_path(
        |name| std::env::var(name).ok(),
        |path| path.exists(),
        cfg!(target_os = "macos"),
    )
}

/// Pure testable helper implementing [`default_ai_sandbox_socket_path`] precedence rules.
fn resolve_ai_sandbox_socket_path<E, F>(env_get: E, path_exists: F, is_macos: bool) -> PathBuf
where
    E: Fn(&str) -> Option<String>,
    F: Fn(&Path) -> bool,
{
    const REL_SOCK: &str = "penguin-ai-sandbox/ipc.sock";

    if let Some(explicit) = env_get(ENV_PENGUIN_AI_SANDBOX_SOCK).filter(|v| !v.is_empty()) {
        return PathBuf::from(explicit);
    }
    if let Some(first_dir) = env_get("RUNTIME_DIRECTORY")
        .as_deref()
        .and_then(|raw| raw.split(':').next())
        .filter(|entry| !entry.is_empty())
    {
        let dir = Path::new(first_dir);
        if dir.is_absolute() {
            return dir.join(REL_SOCK);
        }
    }
    if let Some(xdg) = env_get("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let dir = Path::new(&xdg);
        if dir.is_absolute() {
            let candidate = dir.join(REL_SOCK);
            if path_exists(&candidate) {
                return candidate;
            }
        }
    }
    if is_macos {
        PathBuf::from("/var/run").join(REL_SOCK)
    } else {
        PathBuf::from("/run").join(REL_SOCK)
    }
}

/// Optional Orca pane/workspace metadata attached to sandbox registrations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrcaMetadata {
    /// Orca terminal pane identifier.
    #[serde(default)]
    pub pane_key: Option<String>,
    /// Orca workspace identifier.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Orca git worktree identifier.
    #[serde(default)]
    pub worktree_id: Option<String>,
    /// Orca UI tab identifier.
    #[serde(default)]
    pub tab_id: Option<String>,
}

/// Isolation tier for a host-side MCP server (`penguin-ai-sandbox` wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpIsolationMode {
    /// Runs directly on the host (default).
    #[default]
    Host,
    /// Confined with Linux Landlock or macOS Seatbelt SBPL.
    Os,
}

/// One filesystem rule in a compiled MCP Landlock confinement plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPathRule {
    /// Target filesystem path.
    pub path: PathBuf,
    /// `true` for read-only access, `false` for read-write access.
    pub read_only: bool,
}

/// Outbound endpoint rule in `penguin-ai-sandbox`'s effective policy wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxEndpointRule {
    /// Exact hostname or wildcard `*.domain`.
    pub host: String,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Allowed executable paths; empty means any binary.
    #[serde(default)]
    pub binaries: Vec<String>,
    /// Whether this rule may resolve to a private/non-routable IP address.
    #[serde(default)]
    pub allow_private: bool,
}

/// Compiled OS-native confinement plan for a host MCP server process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpOsIsolationPlan {
    /// Requested isolation mode.
    pub mode: McpIsolationMode,
    /// Whether OS confinement is actively enforced.
    pub effective_enforced: bool,
    /// Read-only / read-write path rules (Linux Landlock).
    pub path_rules: Vec<McpPathRule>,
    /// Allowed outbound TCP ports (unmanaged Landlock ABI v4+).
    pub allowed_tcp_ports: Vec<u16>,
    /// Give the server its own empty, writable `/tmp` instead of the host's.
    #[serde(default)]
    pub private_tmp: bool,
    /// Managed machines only: allowed `host:port` endpoint pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_endpoints: Vec<AiSandboxEndpointRule>,
    /// Generated macOS Seatbelt SBPL profile (when targeting macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos_seatbelt_profile: Option<String>,
}

/// Playwright/Chromium egress policy section mirrored from `penguin-ai-sandbox`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxPlaywrightPolicy {
    /// Enables dedicated Playwright/Chromium egress confinement when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Permitted destination IP CIDRs or IP literals.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Permitted destination FQDNs or `*.domain.tld` wildcards.
    #[serde(default)]
    pub allow_fqdns: Vec<String>,
    /// Permitted destination TCP ports (defaults to `[80, 443]` when empty).
    #[serde(default)]
    pub allow_ports: Vec<u16>,
    /// Denied destination IP CIDRs, IP literals, or FQDNs (checked before allowlists).
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
}

/// Network egress section of [`AiSandboxEffectivePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxNetworkPolicy {
    /// Ordered list of allowed outbound endpoints.
    #[serde(default)]
    pub endpoints: Vec<AiSandboxEndpointRule>,
}

/// Filesystem access section of [`AiSandboxEffectivePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxFilesystemPolicy {
    /// Read-only paths.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Read-write paths.
    #[serde(default)]
    pub read_write: Vec<String>,
    /// Always-denied paths.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Protects `.git/hooks` read-only when `true`.
    #[serde(default = "default_true")]
    pub protect_git_hooks: bool,
    /// Prior filesystem policy ceilings retained after tighten-only overlays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ceilings: Vec<AiSandboxFilesystemPolicy>,
}

impl Default for AiSandboxFilesystemPolicy {
    fn default() -> Self {
        Self {
            read_only: Vec::new(),
            read_write: Vec::new(),
            deny: Vec::new(),
            protect_git_hooks: true,
            ceilings: Vec::new(),
        }
    }
}

/// Environment pass-through section of [`AiSandboxEffectivePolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxEnvPolicy {
    /// Host variable names permitted into the sandbox.
    #[serde(default)]
    pub pass_through: Vec<String>,
}

/// Resource ceilings in [`AiSandboxEffectivePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxResourceLimits {
    /// CPU count ceiling.
    pub cpus: u32,
    /// Memory ceiling in MiB.
    pub mem_mib: u64,
    /// Maximum number of processes/PIDs.
    pub pids_max: u32,
    /// Maximum open file descriptors.
    pub nofile: u64,
}

impl Default for AiSandboxResourceLimits {
    fn default() -> Self {
        Self {
            cpus: 4,
            mem_mib: 4096,
            pids_max: 1024,
            nofile: 65536,
        }
    }
}

/// Mandatory gVisor hardening controls in [`AiSandboxEffectivePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxGvisorControls {
    /// Enforce TLS ClientHello SNI matching the `CONNECT` host on port 443.
    #[serde(default = "default_true")]
    pub enforce_tls_sni: bool,
    /// Enforce `/proc` binary attribution matching endpoint `binaries`.
    #[serde(default = "default_true")]
    pub enforce_binary_identity: bool,
    /// Enable guest Landlock ABI v3 inside `runsc`.
    #[serde(default = "default_true")]
    pub guest_landlock: bool,
}

impl Default for AiSandboxGvisorControls {
    fn default() -> Self {
        Self {
            enforce_tls_sni: true,
            enforce_binary_identity: true,
            guest_landlock: true,
        }
    }
}

/// Effective sandbox policy served over IPC by `penguin-ai-sandbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxEffectivePolicy {
    /// Policy schema version (always `1`).
    pub version: u32,
    /// Outbound network allow-list.
    pub network: AiSandboxNetworkPolicy,
    /// Filesystem mount/access policy.
    pub filesystem: AiSandboxFilesystemPolicy,
    /// Environment variable pass-through policy.
    pub env: AiSandboxEnvPolicy,
    /// Allowed credential names (never secret values).
    pub credentials: Vec<String>,
    /// Allowed MCP server names.
    pub mcp_servers: Vec<String>,
    /// Allowed plugin names.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Allowed harness names.
    #[serde(default)]
    pub harnesses: Vec<String>,
    /// Compute resource ceilings.
    pub resources: AiSandboxResourceLimits,
    /// Mandatory gVisor hardening controls.
    pub gvisor: AiSandboxGvisorControls,
    /// Optional Playwright/Chromium egress policy.
    #[serde(default)]
    pub playwright: AiSandboxPlaywrightPolicy,
}

impl Default for AiSandboxEffectivePolicy {
    fn default() -> Self {
        Self {
            version: 1,
            network: AiSandboxNetworkPolicy::default(),
            filesystem: AiSandboxFilesystemPolicy::default(),
            env: AiSandboxEnvPolicy::default(),
            credentials: Vec::new(),
            mcp_servers: Vec::new(),
            plugins: Vec::new(),
            harnesses: Vec::new(),
            resources: AiSandboxResourceLimits::default(),
            gvisor: AiSandboxGvisorControls::default(),
            playwright: AiSandboxPlaywrightPolicy::default(),
        }
    }
}

/// Resolved feature-flag snapshot sent by `penguin-ai-sandbox`.
///
/// Missing booleans default to `true` (feature/protection active) to match
/// opt-out kill-switch semantics in air-gapped deployments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxResolvedFlags {
    /// TLS ClientHello SNI verification active.
    #[serde(default = "default_true")]
    pub sni_check: bool,
    /// Binary identity allowlist active.
    #[serde(default = "default_true")]
    pub binary_check: bool,
    /// Guest Landlock active.
    #[serde(default = "default_true")]
    pub guest_landlock: bool,
    /// Plugin marketplace and dynamic harnesses active.
    #[serde(default = "default_true")]
    pub plugins: bool,
    /// OS-native MCP confinement active.
    #[serde(default = "default_true")]
    pub mcp_isolation: bool,
    /// Live policy hot-reload active.
    #[serde(default = "default_true")]
    pub hot_reload: bool,
    /// Automatic gVisor runtime installation active.
    #[serde(default = "default_true")]
    pub auto_install: bool,
    /// Linux host-side Landlock confinement active.
    #[serde(default = "default_true")]
    pub landlock: bool,
    /// macOS Seatbelt wrapping active.
    #[serde(default = "default_true")]
    pub seatbelt: bool,
    /// Guest virtual userns non-root drop active.
    #[serde(default = "default_true")]
    pub guest_userns: bool,
    /// Host-side Kubernetes API proxy active.
    #[serde(default = "default_true")]
    pub kube_proxy: bool,
    /// Host-side git credential proxy active.
    #[serde(default = "default_true")]
    pub git_cred: bool,
    /// Host-side git signing proxy active.
    #[serde(default = "default_true")]
    pub git_sign: bool,
    /// Multiplexed host MCP gateway active.
    #[serde(default = "default_true")]
    pub mcp_gateway: bool,
    /// Persistent reusable sessions active.
    #[serde(default = "default_true")]
    pub persistent_sessions: bool,
    /// Orca bot RPC and MCP bridge active.
    #[serde(default = "default_true")]
    pub orca_bot_bridge: bool,
    /// Automatic parent git repo mounting for worktrees active.
    #[serde(default = "default_true")]
    pub git_parent_mount: bool,
    /// Linux host-proxied zero-overlay rootfs mode active.
    #[serde(default = "default_true")]
    pub host_rootfs: bool,
    /// Host-side credential vault injection active.
    #[serde(default = "default_true")]
    pub vault_injection: bool,
    /// Interactive Linux PTY allocation active.
    #[serde(default = "default_true")]
    pub pty: bool,
}

impl Default for AiSandboxResolvedFlags {
    fn default() -> Self {
        Self {
            sni_check: true,
            binary_check: true,
            guest_landlock: true,
            plugins: true,
            mcp_isolation: true,
            hot_reload: true,
            auto_install: true,
            landlock: true,
            seatbelt: true,
            guest_userns: true,
            kube_proxy: true,
            git_cred: true,
            git_sign: true,
            mcp_gateway: true,
            persistent_sessions: true,
            orca_bot_bridge: true,
            git_parent_mount: true,
            host_rootfs: true,
            vault_injection: true,
            pty: true,
        }
    }
}

/// Read-only policy snapshot returned by [`AiSandboxResponse::Policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxPolicySnapshot {
    /// Effective policy document.
    pub policy: AiSandboxEffectivePolicy,
    /// `policy_etag` of the managed policy, if supplied.
    pub etag: Option<String>,
    /// `true` when the machine is governed by a managed policy.
    pub managed: bool,
    /// `false` when policy, overlay, or stored state is unusable.
    pub allow_new_sandboxes: bool,
    /// Reason new sandboxes are refused, if any.
    pub deny_reason: Option<String>,
    /// Running sandbox IDs that must be stopped.
    pub stop_sandbox_ids: Vec<String>,
    /// Resolved feature flags from `penguin-ai-sandbox`.
    #[serde(default)]
    pub flags: AiSandboxResolvedFlags,
    /// Path to the managed gVisor runtime binary, if installed.
    #[serde(default)]
    pub runtime_path: Option<String>,
    /// Daemon version string reported by `penguin-ai-sandbox`.
    #[serde(default)]
    pub daemon_version: String,
    /// Daemon process ID reported by `penguin-ai-sandbox`.
    #[serde(default)]
    pub daemon_pid: u32,
}

/// Tracked sandbox entry matching `penguin-ai-sandbox::store::SandboxRecord` plus optional metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxRecord {
    /// Sandbox ID (`[a-z0-9][a-z0-9._-]{0,127}`).
    pub sandbox_id: String,
    /// Agent profile name (`claude`, `codex`, `agy`, `opencode`, ...).
    pub agent: String,
    /// `"running"`, `"stopping"`, or `"stopped"`.
    pub state: String,
    /// ISO-8601 UTC start timestamp.
    pub started_at: String,
    /// Host PID of the sandbox process, if known.
    pub pid: Option<u32>,
    /// Whether WaddleAI or an operator requested a stop.
    pub pending_stop: bool,
    /// Kernel UID of the IPC peer that registered this sandbox.
    #[serde(default)]
    pub owner_uid: Option<u32>,
    /// Machine boot ID when registered, if known.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Set when `pid` was observed alive at registration.
    #[serde(default)]
    pub pid_seen: bool,
    /// Process start timestamp in clock ticks since boot, if known.
    #[serde(default)]
    pub pid_started: Option<u64>,
    /// Optional human-readable sandbox session name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional host working directory bound to the sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Optional Orca workspace/pane metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orca: Option<OrcaMetadata>,
    /// Optional `gshell` client version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gshell_version: Option<String>,
    /// Optional guest rootfs/binary fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_fingerprint: Option<String>,
    /// Optional enabled feature labels reported at registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// One egress audit event matching `penguin-ai-sandbox::store::AuditEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSandboxAuditEvent {
    /// Canonical lowercase UUID v4.
    pub event_id: String,
    /// ISO-8601 timestamp with offset (`Z` or `±hh:mm`).
    pub occurred_at: String,
    /// Sandbox ID that generated this event.
    pub sandbox_id: String,
    /// Destination host, or `None`.
    pub host: Option<String>,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Whether the connection was allowed.
    pub allowed: bool,
    /// Denial or allow reason, or `None`.
    pub reason: Option<String>,
    /// Client binary path from `/proc`, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Matched policy rule, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
}

/// Receipt returned when `RecordAudit` accepts at least one event.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditReceipt {
    /// Events accepted into the durable audit queue.
    pub accepted: usize,
    /// Events refused by validation.
    pub refused: usize,
    /// Zero-based indices in the submitted batch of refused events.
    pub refused_positions: Vec<usize>,
}

/// Request sent to `penguin-ai-sandbox` over its local Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AiSandboxRequest {
    /// Health and metadata probe.
    Ping,
    /// Fetch the current effective policy snapshot and stop list.
    GetPolicy,
    /// Register a newly started sandbox and obtain an upstream proxy address + token.
    RegisterSandbox {
        /// Unique sandbox identifier.
        sandbox_id: String,
        /// Agent profile name.
        agent: String,
        /// ISO-8601 UTC start timestamp.
        started_at: String,
        /// Host PID of the sandbox lifetime process.
        pid: Option<u32>,
        /// Optional human-readable sandbox session name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional host working directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workdir: Option<String>,
        /// Optional Orca pane/workspace metadata.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca: Option<OrcaMetadata>,
        /// Optional `gshell` client version string.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gshell_version: Option<String>,
        /// Optional guest rootfs/binary fingerprint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest_fingerprint: Option<String>,
        /// Optional list of enabled sandbox feature labels.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    /// Update a registered sandbox's lifecycle state.
    UpdateSandboxState {
        /// Target sandbox identifier.
        sandbox_id: String,
        /// New state (`"running"` or `"stopped"`).
        state: String,
    },
    /// List tracked sandboxes visible to the caller.
    ListSandboxes,
    /// Request shutdown of a tracked sandbox.
    StopSandbox {
        /// Target sandbox identifier.
        sandbox_id: String,
    },
    /// Prune stopped sandboxes matching age or `all`.
    CleanSandboxes {
        /// When `true`, clean all eligible stopped sandboxes regardless of age.
        #[serde(default)]
        all: bool,
        /// Minimum age in seconds before cleaning stopped sandboxes.
        #[serde(default)]
        max_age_secs: u64,
    },
    /// Query recent audit events, optionally filtered by sandbox ID.
    GetAuditEvents {
        /// Optional sandbox ID filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_id: Option<String>,
        /// Maximum number of events to return.
        #[serde(default)]
        limit: usize,
    },
    /// Append egress audit events into the daemon's bounded queue.
    RecordAudit {
        /// Audit events to record.
        events: Vec<AiSandboxAuditEvent>,
    },
    /// Evaluate filesystem access under the active policy.
    CheckFsAccess {
        /// Candidate host path to evaluate.
        path: String,
    },
    /// Compile and validate an OS-native MCP isolation plan.
    PlanMcpIsolation {
        /// Requested isolation mode.
        mode: McpIsolationMode,
        /// Extra read-only paths.
        extra_ro: Vec<String>,
        /// Extra read-write paths.
        extra_rw: Vec<String>,
        /// Allowed outbound TCP ports.
        ports: Vec<u16>,
        /// Optional MCP server name (required in managed mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
    },
    /// Trigger an immediate policy reload inside `penguin-ai-sandbox`.
    ReloadPolicy,
}

/// Response returned by `penguin-ai-sandbox` over its local Unix domain socket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AiSandboxResponse {
    /// Reply to [`AiSandboxRequest::Ping`].
    Pong {
        /// Daemon version string.
        version: String,
        /// Daemon PID.
        pid: u32,
        /// Active sandbox count.
        active_sandboxes: usize,
        /// Whether managed policy enforcement is active.
        managed: bool,
        /// Whether the gVisor runtime binary is installed.
        runtime_installed: bool,
        /// Active managed policy ETag, if any.
        policy_etag: Option<String>,
    },
    /// Reply to [`AiSandboxRequest::GetPolicy`].
    Policy {
        /// Policy snapshot payload.
        snapshot: Box<AiSandboxPolicySnapshot>,
    },
    /// Reply to [`AiSandboxRequest::RegisterSandbox`].
    Registered {
        /// Loopback address (`127.0.0.1:<port>`) of the upstream egress proxy.
        egress_proxy_addr: String,
        /// Per-sandbox bearer token for upstream `CONNECT` chaining (redacted in `Debug`).
        proxy_token: String,
    },
    /// Reply to [`AiSandboxRequest::CheckFsAccess`].
    FsDecision {
        /// Resolved access (`deny`, `read_only`, `read_write`, `none`).
        access: String,
        /// Canonical resolved path when access is granted.
        resolved_path: Option<String>,
    },
    /// Reply to [`AiSandboxRequest::PlanMcpIsolation`].
    McpPlan {
        /// Compiled OS isolation plan.
        plan: Box<McpOsIsolationPlan>,
    },
    /// Reply to [`AiSandboxRequest::ListSandboxes`].
    SandboxList {
        /// Tracked sandbox records.
        sandboxes: Vec<AiSandboxRecord>,
    },
    /// Reply to [`AiSandboxRequest::CleanSandboxes`].
    CleanReport {
        /// Total records examined.
        examined: usize,
        /// Records removed.
        cleaned: usize,
        /// Records skipped.
        skipped: usize,
    },
    /// Reply to [`AiSandboxRequest::GetAuditEvents`].
    AuditList {
        /// Returned audit events.
        events: Vec<AiSandboxAuditEvent>,
    },
    /// Generic acknowledgement.
    Ok {
        /// Receipt for `RecordAudit`, absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditReceipt>,
    },
    /// Request refused or failed.
    Error {
        /// Human-readable error message.
        message: String,
    },
}

impl fmt::Debug for AiSandboxResponse {
    /// Redacts `proxy_token` so secrets cannot reach logs through `{:?}`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pong {
                version,
                pid,
                active_sandboxes,
                managed,
                runtime_installed,
                policy_etag,
            } => f
                .debug_struct("Pong")
                .field("version", version)
                .field("pid", pid)
                .field("active_sandboxes", active_sandboxes)
                .field("managed", managed)
                .field("runtime_installed", runtime_installed)
                .field("policy_etag", policy_etag)
                .finish(),
            Self::Policy { snapshot } => f
                .debug_struct("Policy")
                .field("snapshot", snapshot)
                .finish(),
            Self::Registered {
                egress_proxy_addr,
                proxy_token: _,
            } => f
                .debug_struct("Registered")
                .field("egress_proxy_addr", egress_proxy_addr)
                .field("proxy_token", &"<redacted>")
                .finish(),
            Self::FsDecision {
                access,
                resolved_path,
            } => f
                .debug_struct("FsDecision")
                .field("access", access)
                .field("resolved_path", resolved_path)
                .finish(),
            Self::McpPlan { plan } => f.debug_struct("McpPlan").field("plan", plan).finish(),
            Self::SandboxList { sandboxes } => f
                .debug_struct("SandboxList")
                .field("sandboxes", sandboxes)
                .finish(),
            Self::CleanReport {
                examined,
                cleaned,
                skipped,
            } => f
                .debug_struct("CleanReport")
                .field("examined", examined)
                .field("cleaned", cleaned)
                .field("skipped", skipped)
                .finish(),
            Self::AuditList { events } => {
                f.debug_struct("AuditList").field("events", events).finish()
            }
            Self::Ok { audit } => f.debug_struct("Ok").field("audit", audit).finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// Sends a single JSON-lines request to `sock_path` and parses the response.
///
/// Uses a 10s read/write timeout and caps the response line at
/// [`MAX_AI_SANDBOX_IPC_LINE_BYTES`]. Does not require the server UID to match
/// the caller UID because `penguin-ai-sandbox` may run as root or a service user.
#[cfg(unix)]
pub fn send_ai_sandbox_request(
    sock_path: &Path,
    req: &AiSandboxRequest,
) -> Result<AiSandboxResponse, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut payload =
        serde_json::to_vec(req).map_err(|e| format!("failed to encode ai-sandbox request: {e}"))?;
    if payload.len() >= MAX_AI_SANDBOX_IPC_LINE_BYTES {
        return Err(format!(
            "ai-sandbox request exceeds max line size of {MAX_AI_SANDBOX_IPC_LINE_BYTES} bytes"
        ));
    }
    payload.push(b'\n');

    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to penguin-ai-sandbox socket {}: {e}",
            sock_path.display()
        )
    })?;
    let timeout = Some(Duration::from_secs(10));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    stream
        .write_all(&payload)
        .map_err(|e| format!("failed to send ai-sandbox request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed to flush ai-sandbox request: {e}"))?;

    let mut reader = BufReader::new(stream).take((MAX_AI_SANDBOX_IPC_LINE_BYTES + 1) as u64);
    let mut line = Vec::new();
    let n = reader
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("failed to read ai-sandbox response: {e}"))?;
    if n == 0 {
        return Err("penguin-ai-sandbox closed connection without replying".to_string());
    }
    if line.len() > MAX_AI_SANDBOX_IPC_LINE_BYTES {
        return Err(format!(
            "penguin-ai-sandbox response exceeded {MAX_AI_SANDBOX_IPC_LINE_BYTES} bytes"
        ));
    }

    serde_json::from_slice::<AiSandboxResponse>(&line)
        .map_err(|e| format!("invalid penguin-ai-sandbox IPC response JSON: {e}"))
}

/// Checks whether normalized absolute path `parent` equals or contains `child` component-wise.
fn path_covers(parent: &str, child: &str) -> bool {
    let p = Path::new(parent);
    let c = Path::new(child);
    if !p.is_absolute() || !c.is_absolute() {
        return false;
    }
    let p_comps: Vec<Component<'_>> = p.components().collect();
    let c_comps: Vec<Component<'_>> = c.components().collect();
    if p_comps.len() > c_comps.len() {
        return false;
    }
    p_comps.iter().zip(c_comps.iter()).all(|(a, b)| a == b)
}

/// Intersects two binary allowlists, where an empty list means "any binary".
fn intersect_binary_rules(local: &[BinaryRule], managed: &[String]) -> Option<Vec<BinaryRule>> {
    match (local.is_empty(), managed.is_empty()) {
        (true, true) => Some(Vec::new()),
        (true, false) => Some(
            managed
                .iter()
                .map(|p| BinaryRule { path: p.clone() })
                .collect(),
        ),
        (false, true) => Some(local.to_vec()),
        (false, false) => {
            let mset: BTreeSet<&str> = managed.iter().map(String::as_str).collect();
            let inter: Vec<BinaryRule> = local
                .iter()
                .filter(|b| mset.contains(b.path.as_str()))
                .cloned()
                .collect();
            if inter.is_empty() { None } else { Some(inter) }
        }
    }
}

/// Narrows a local hostname pattern against a managed hostname pattern.
fn intersect_host_pattern(local_pat: &str, managed_pat: &str) -> Option<String> {
    let norm_local = normalize_host_str(local_pat);
    let norm_managed = normalize_host_str(managed_pat);
    if norm_local == norm_managed {
        return Some(local_pat.to_string());
    }
    if host_matches(managed_pat, &norm_local) {
        return Some(local_pat.to_string());
    }
    if host_matches(local_pat, &norm_managed) {
        return Some(managed_pat.to_string());
    }
    None
}

/// Tightens a local [`PlaywrightPolicy`] against the managed [`AiSandboxPlaywrightPolicy`].
fn clamp_playwright_policy(
    local: &PlaywrightPolicy,
    managed: &AiSandboxPlaywrightPolicy,
) -> PlaywrightPolicy {
    let mut deny_set: BTreeSet<String> = local
        .deny_cidrs
        .iter()
        .chain(&managed.deny_cidrs)
        .cloned()
        .collect();
    if !managed.enabled {
        return PlaywrightPolicy {
            enabled: false,
            allow_cidrs: Vec::new(),
            allow_fqdns: Vec::new(),
            allow_ports: Vec::new(),
            deny_cidrs: deny_set.into_iter().collect(),
            binaries: local.binaries.clone(),
        };
    }

    let managed_cidrs: BTreeSet<String> = managed
        .allow_cidrs
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let allow_cidrs: Vec<String> = local
        .allow_cidrs
        .iter()
        .filter(|s| managed_cidrs.contains(&s.trim().to_ascii_lowercase()))
        .cloned()
        .collect();

    let mut fqdns_seen = BTreeSet::new();
    let mut allow_fqdns = Vec::new();
    for lf in &local.allow_fqdns {
        for mf in &managed.allow_fqdns {
            if let Some(narrowed) = intersect_host_pattern(lf, mf)
                && fqdns_seen.insert(narrowed.to_ascii_lowercase())
            {
                allow_fqdns.push(narrowed);
            }
        }
    }

    let default_ports: [u16; 2] = [80, 443];
    let local_ports: BTreeSet<u16> = if local.allow_ports.is_empty() {
        default_ports.into_iter().collect()
    } else {
        local.allow_ports.iter().copied().collect()
    };
    let managed_ports: BTreeSet<u16> = if managed.allow_ports.is_empty() {
        default_ports.into_iter().collect()
    } else {
        managed.allow_ports.iter().copied().collect()
    };
    let allow_ports: Vec<u16> = if local.allow_ports.is_empty() && managed.allow_ports.is_empty() {
        Vec::new()
    } else {
        local_ports.intersection(&managed_ports).copied().collect()
    };
    let ports_empty_fail_closed = (!local.allow_ports.is_empty()
        || !managed.allow_ports.is_empty())
        && allow_ports.is_empty();

    let deny_cidrs: Vec<String> = std::mem::take(&mut deny_set).into_iter().collect();
    PlaywrightPolicy {
        enabled: local.enabled && managed.enabled && !ports_empty_fail_closed,
        allow_cidrs,
        allow_fqdns,
        allow_ports,
        deny_cidrs,
        binaries: local.binaries.clone(),
    }
}

/// Applies tighten-only clamping from a [`AiSandboxPolicySnapshot`] to a local [`PolicyManifest`].
///
/// In unmanaged mode (`!snapshot.managed`), returns a clone of `local` unchanged.
/// In managed mode, refuses if `!snapshot.allow_new_sandboxes`, validates version
/// and resource bounds, intersects endpoints/env/credentials/mcp_servers/playwright
/// allowlists, unions deny paths and playwright `deny_cidrs`, clamps resource limits
/// to the minimum, and keeps security booleans enabled whenever either side enables them.
pub fn apply_managed_snapshot_to_manifest(
    local: &PolicyManifest,
    snapshot: &AiSandboxPolicySnapshot,
) -> Result<PolicyManifest, String> {
    if !snapshot.managed {
        return Ok(local.clone());
    }
    if !snapshot.allow_new_sandboxes {
        return Err(snapshot
            .deny_reason
            .clone()
            .unwrap_or_else(|| "managed policy denies new sandboxes".to_string()));
    }
    let mp = &snapshot.policy;
    if mp.version != 1 {
        return Err(format!(
            "unsupported managed policy version {} (expected 1)",
            mp.version
        ));
    }
    if mp.resources.cpus == 0
        || mp.resources.mem_mib == 0
        || mp.resources.pids_max == 0
        || mp.resources.nofile == 0
    {
        return Err("managed policy resource limits must all be >= 1".to_string());
    }

    let mut out = local.clone();

    // 1. Intersect network endpoints and binary allowlists.
    let mut clamped_rules: BTreeMap<String, NetworkRule> = BTreeMap::new();
    for (rule_key, rule) in &local.network_policies {
        let mut grouped: BTreeMap<Vec<String>, Vec<crate::policy::EndpointRule>> = BTreeMap::new();
        for le in &rule.endpoints {
            for me in &mp.network.endpoints {
                if le.port != me.port {
                    continue;
                }
                let Some(host) = intersect_host_pattern(&le.host, &me.host) else {
                    continue;
                };
                let Some(bins) = intersect_binary_rules(&rule.binaries, &me.binaries) else {
                    continue;
                };
                // Every overlapping managed rule on the same port must permit private IPs.
                let norm_host = normalize_host_str(&host);
                let managed_all_private = mp
                    .network
                    .endpoints
                    .iter()
                    .filter(|cand| {
                        cand.port == le.port
                            && (host_matches(&cand.host, &norm_host)
                                || host_matches(&host, &normalize_host_str(&cand.host)))
                    })
                    .all(|cand| cand.allow_private);
                let bin_key: Vec<String> = bins.iter().map(|b| b.path.clone()).collect();
                let entry = grouped.entry(bin_key).or_default();
                let candidate = crate::policy::EndpointRule {
                    host,
                    port: le.port,
                    allow_private: le.allow_private && managed_all_private,
                };
                if !entry.contains(&candidate) {
                    entry.push(candidate);
                }
            }
        }
        let multi = grouped.len() > 1;
        for (idx, (bin_paths, endpoints)) in grouped.into_iter().enumerate() {
            let key = if multi {
                format!("{rule_key}__{idx}")
            } else {
                rule_key.clone()
            };
            clamped_rules.insert(
                key,
                NetworkRule {
                    name: rule.name.clone(),
                    endpoints,
                    binaries: bin_paths
                        .into_iter()
                        .map(|path| BinaryRule { path })
                        .collect(),
                },
            );
        }
    }
    out.network_policies = clamped_rules;

    // 2. Clamp filesystem paths (union deny, tighten read_only/read_write/mounts).
    let managed_deny: BTreeSet<&str> = mp.filesystem.deny.iter().map(String::as_str).collect();
    let mut deny_set: BTreeSet<String> = local.filesystem_policy.deny.iter().cloned().collect();
    for d in &mp.filesystem.deny {
        deny_set.insert(d.clone());
    }
    out.filesystem_policy.deny = deny_set.into_iter().collect();

    let covered_by_rw = |p: &str| mp.filesystem.read_write.iter().any(|m| path_covers(m, p));
    let covered_by_ro_or_rw = |p: &str| {
        mp.filesystem
            .read_only
            .iter()
            .chain(&mp.filesystem.read_write)
            .any(|m| path_covers(m, p))
    };
    let denied = |p: &str| managed_deny.iter().any(|d| path_covers(d, p));

    out.filesystem_policy.read_write = local
        .filesystem_policy
        .read_write
        .iter()
        .filter(|p| covered_by_rw(p) && !denied(p))
        .cloned()
        .collect();

    let mut ro_set: BTreeSet<String> = local
        .filesystem_policy
        .read_only
        .iter()
        .filter(|p| covered_by_ro_or_rw(p) && !denied(p))
        .cloned()
        .collect();
    for m_ro in &mp.filesystem.read_only {
        if local
            .filesystem_policy
            .read_write
            .iter()
            .any(|l_rw| path_covers(l_rw, m_ro))
        {
            ro_set.insert(m_ro.clone());
        }
    }
    out.filesystem_policy.read_only = ro_set.into_iter().collect();

    out.filesystem_policy.mounts = local
        .filesystem_policy
        .mounts
        .iter()
        .filter(|m| {
            if denied(&m.host) {
                return false;
            }
            if m.read_only {
                covered_by_ro_or_rw(&m.host)
            } else {
                covered_by_rw(&m.host)
            }
        })
        .cloned()
        .collect();

    out.filesystem_policy.protect_git_hooks =
        local.filesystem_policy.protect_git_hooks || mp.filesystem.protect_git_hooks;

    // 3. Clamp resource limits to minimums.
    out.resources.cpus = out.resources.cpus.min(mp.resources.cpus);
    out.resources.mem_mib = out.resources.mem_mib.min(mp.resources.mem_mib);
    out.resources.pids_max = out.resources.pids_max.min(mp.resources.pids_max);
    out.resources.nofile = out.resources.nofile.min(mp.resources.nofile);

    // 4. Tighten gVisor safety booleans monotonically.
    out.gvisor.enforce_tls_sni |= mp.gvisor.enforce_tls_sni;
    out.gvisor.enforce_binary_identity |= mp.gvisor.enforce_binary_identity;
    out.gvisor.guest_landlock |= mp.gvisor.guest_landlock;

    // 5. Intersect env pass_through, credentials, and mcp_servers.
    let allowed_env: BTreeSet<&str> = mp.env.pass_through.iter().map(String::as_str).collect();
    out.env.pass_through = local
        .env
        .pass_through
        .iter()
        .filter(|k| allowed_env.contains(k.as_str()))
        .cloned()
        .collect();

    let allowed_creds: BTreeSet<&str> = mp.credentials.iter().map(String::as_str).collect();
    out.credentials
        .retain(|name, _| allowed_creds.contains(name.as_str()));

    let allowed_mcps: BTreeSet<&str> = mp.mcp_servers.iter().map(String::as_str).collect();
    out.mcp_servers
        .retain(|name, _| allowed_mcps.contains(name.as_str()));

    // 6. Clamp PlaywrightPolicy (managed disabled stays disabled, allowlists intersect, deny unions).
    out.playwright = clamp_playwright_policy(&local.playwright, &mp.playwright);

    Ok(out)
}

/// Converts [`AiSandboxResolvedFlags`] into `gshell`'s `gshell.disable-*` kill-switch map.
///
/// Each enabled field maps to `false` (kill-switch off); each disabled field maps to `true`.
pub fn feature_flags_from_resolved(resolved: &AiSandboxResolvedFlags) -> FeatureFlags {
    let mut flags = BTreeMap::new();
    flags.insert(FLAG_DISABLE_SNI_CHECK.to_string(), !resolved.sni_check);
    flags.insert(
        FLAG_DISABLE_BINARY_CHECK.to_string(),
        !resolved.binary_check,
    );
    flags.insert(
        FLAG_DISABLE_GUEST_LANDLOCK.to_string(),
        !resolved.guest_landlock,
    );
    flags.insert(FLAG_DISABLE_PLUGINS.to_string(), !resolved.plugins);
    flags.insert(
        FLAG_DISABLE_MCP_ISOLATION.to_string(),
        !resolved.mcp_isolation,
    );
    flags.insert(FLAG_DISABLE_HOT_RELOAD.to_string(), !resolved.hot_reload);
    flags.insert(
        FLAG_DISABLE_AUTO_INSTALL.to_string(),
        !resolved.auto_install,
    );
    flags.insert(FLAG_DISABLE_LANDLOCK.to_string(), !resolved.landlock);
    flags.insert(FLAG_DISABLE_SEATBELT.to_string(), !resolved.seatbelt);
    flags.insert(
        FLAG_DISABLE_GUEST_USERNS.to_string(),
        !resolved.guest_userns,
    );
    flags.insert(FLAG_DISABLE_KUBE_PROXY.to_string(), !resolved.kube_proxy);
    flags.insert(FLAG_DISABLE_GIT_CRED.to_string(), !resolved.git_cred);
    flags.insert(FLAG_DISABLE_GIT_SIGN.to_string(), !resolved.git_sign);
    flags.insert(FLAG_DISABLE_MCP_GATEWAY.to_string(), !resolved.mcp_gateway);
    flags.insert(
        FLAG_DISABLE_PERSISTENT_SESSIONS.to_string(),
        !resolved.persistent_sessions,
    );
    flags.insert(
        FLAG_DISABLE_ORCA_BOT_BRIDGE.to_string(),
        !resolved.orca_bot_bridge,
    );
    flags.insert(
        FLAG_DISABLE_GIT_PARENT_MOUNT.to_string(),
        !resolved.git_parent_mount,
    );
    flags.insert(FLAG_DISABLE_HOST_ROOTFS.to_string(), !resolved.host_rootfs);
    flags.insert(
        FLAG_DISABLE_VAULT_INJECTION.to_string(),
        !resolved.vault_injection,
    );
    flags.insert(FLAG_DISABLE_PTY.to_string(), !resolved.pty);
    FeatureFlags { flags }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{CredentialRule, EndpointRule, McpServerRule};

    #[test]
    fn test_socket_discovery_precedence() {
        let env_map = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(ek, _)| *ek == k)
                    .map(|(_, v)| (*v).to_string())
            }
        };

        // 1. Explicit env var wins over everything.
        assert_eq!(
            resolve_ai_sandbox_socket_path(
                env_map(&[
                    (ENV_PENGUIN_AI_SANDBOX_SOCK, "/custom/ai.sock"),
                    ("RUNTIME_DIRECTORY", "/run/rt"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                ]),
                |_| true,
                false,
            ),
            PathBuf::from("/custom/ai.sock")
        );

        // 2. Empty explicit env falls through to first absolute RUNTIME_DIRECTORY entry.
        assert_eq!(
            resolve_ai_sandbox_socket_path(
                env_map(&[
                    (ENV_PENGUIN_AI_SANDBOX_SOCK, ""),
                    ("RUNTIME_DIRECTORY", "/run/rt1:/run/rt2"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                ]),
                |_| true,
                false,
            ),
            PathBuf::from("/run/rt1/penguin-ai-sandbox/ipc.sock")
        );

        // 3. Relative RUNTIME_DIRECTORY skipped; existing XDG_RUNTIME_DIR socket used.
        assert_eq!(
            resolve_ai_sandbox_socket_path(
                env_map(&[
                    ("RUNTIME_DIRECTORY", "relative/dir"),
                    ("XDG_RUNTIME_DIR", "/run/user/1000"),
                ]),
                |p| p == Path::new("/run/user/1000/penguin-ai-sandbox/ipc.sock"),
                false,
            ),
            PathBuf::from("/run/user/1000/penguin-ai-sandbox/ipc.sock")
        );

        // 4. Non-existent XDG socket falls back to OS default.
        assert_eq!(
            resolve_ai_sandbox_socket_path(
                env_map(&[("XDG_RUNTIME_DIR", "/run/user/1000")]),
                |_| false,
                false,
            ),
            PathBuf::from("/run/penguin-ai-sandbox/ipc.sock")
        );
        assert_eq!(
            resolve_ai_sandbox_socket_path(env_map(&[]), |_| false, true),
            PathBuf::from("/var/run/penguin-ai-sandbox/ipc.sock")
        );
    }

    #[test]
    fn test_request_and_response_serde_round_trip() {
        let requests = vec![
            AiSandboxRequest::Ping,
            AiSandboxRequest::GetPolicy,
            AiSandboxRequest::RegisterSandbox {
                sandbox_id: "sb-1".to_string(),
                agent: "claude".to_string(),
                started_at: "2027-01-01T00:00:00Z".to_string(),
                pid: Some(42),
                name: Some("work".to_string()),
                workdir: Some("/tmp/ws".to_string()),
                orca: Some(OrcaMetadata {
                    pane_key: Some("pane-1".to_string()),
                    workspace_id: Some("ws-1".to_string()),
                    worktree_id: None,
                    tab_id: Some("tab-1".to_string()),
                }),
                gshell_version: Some("0.2.0".to_string()),
                guest_fingerprint: Some("sha256:abc".to_string()),
                features: vec!["pty".to_string()],
            },
            AiSandboxRequest::UpdateSandboxState {
                sandbox_id: "sb-1".to_string(),
                state: "stopped".to_string(),
            },
            AiSandboxRequest::ListSandboxes,
            AiSandboxRequest::StopSandbox {
                sandbox_id: "sb-1".to_string(),
            },
            AiSandboxRequest::CleanSandboxes {
                all: true,
                max_age_secs: 300,
            },
            AiSandboxRequest::GetAuditEvents {
                sandbox_id: Some("sb-1".to_string()),
                limit: 50,
            },
            AiSandboxRequest::RecordAudit {
                events: vec![AiSandboxAuditEvent {
                    event_id: "11111111-1111-4111-8111-111111111111".to_string(),
                    occurred_at: "2027-01-01T00:00:01Z".to_string(),
                    sandbox_id: "sb-1".to_string(),
                    host: Some("api.anthropic.com".to_string()),
                    port: 443,
                    allowed: true,
                    reason: Some("allowed".to_string()),
                    binary_path: Some("/usr/bin/curl".to_string()),
                    matched_rule: Some("api.anthropic.com:443".to_string()),
                }],
            },
            AiSandboxRequest::CheckFsAccess {
                path: "/tmp/file".to_string(),
            },
            AiSandboxRequest::PlanMcpIsolation {
                mode: McpIsolationMode::Os,
                extra_ro: vec!["/usr".to_string()],
                extra_rw: vec!["/tmp".to_string()],
                ports: vec![443],
                server: Some("github".to_string()),
            },
            AiSandboxRequest::ReloadPolicy,
        ];
        for req in &requests {
            let json = serde_json::to_string(req).expect("serialize req");
            let back: AiSandboxRequest = serde_json::from_str(&json).expect("deserialize req");
            assert_eq!(&back, req);
        }

        let responses = vec![
            AiSandboxResponse::Pong {
                version: "0.2.0".to_string(),
                pid: 100,
                active_sandboxes: 2,
                managed: true,
                runtime_installed: true,
                policy_etag: Some("etag1".to_string()),
            },
            AiSandboxResponse::Policy {
                snapshot: Box::new(AiSandboxPolicySnapshot {
                    policy: AiSandboxEffectivePolicy::default(),
                    etag: Some("abc".to_string()),
                    managed: true,
                    allow_new_sandboxes: true,
                    deny_reason: None,
                    stop_sandbox_ids: vec!["old-sb".to_string()],
                    flags: AiSandboxResolvedFlags::default(),
                    runtime_path: Some("/usr/bin/runsc".to_string()),
                    daemon_version: "0.2.0".to_string(),
                    daemon_pid: 100,
                }),
            },
            AiSandboxResponse::Registered {
                egress_proxy_addr: "127.0.0.1:4321".to_string(),
                proxy_token: "secret-proxy-tok".to_string(),
            },
            AiSandboxResponse::FsDecision {
                access: "read_only".to_string(),
                resolved_path: Some("/usr/bin".to_string()),
            },
            AiSandboxResponse::McpPlan {
                plan: Box::new(McpOsIsolationPlan {
                    mode: McpIsolationMode::Os,
                    effective_enforced: false,
                    path_rules: vec![McpPathRule {
                        path: PathBuf::from("/usr"),
                        read_only: true,
                    }],
                    allowed_tcp_ports: vec![443],
                    private_tmp: true,
                    allowed_endpoints: vec![AiSandboxEndpointRule {
                        host: "api.github.com".to_string(),
                        port: 443,
                        binaries: Vec::new(),
                        allow_private: false,
                    }],
                    macos_seatbelt_profile: None,
                }),
            },
            AiSandboxResponse::SandboxList {
                sandboxes: vec![AiSandboxRecord {
                    sandbox_id: "sb-1".to_string(),
                    agent: "claude".to_string(),
                    state: "running".to_string(),
                    started_at: "2027-01-01T00:00:00Z".to_string(),
                    pid: Some(42),
                    pending_stop: false,
                    owner_uid: Some(1000),
                    boot_id: Some("boot-1".to_string()),
                    pid_seen: true,
                    pid_started: Some(12345),
                    name: Some("dev".to_string()),
                    workdir: Some("/tmp/ws".to_string()),
                    orca: None,
                    gshell_version: Some("0.2.0".to_string()),
                    guest_fingerprint: None,
                    features: vec!["pty".to_string()],
                }],
            },
            AiSandboxResponse::CleanReport {
                examined: 3,
                cleaned: 2,
                skipped: 1,
            },
            AiSandboxResponse::AuditList { events: Vec::new() },
            AiSandboxResponse::Ok {
                audit: Some(AuditReceipt {
                    accepted: 1,
                    refused: 0,
                    refused_positions: Vec::new(),
                }),
            },
            AiSandboxResponse::Error {
                message: "boom".to_string(),
            },
        ];
        for resp in &responses {
            let json = serde_json::to_string(resp).expect("serialize resp");
            let back: AiSandboxResponse = serde_json::from_str(&json).expect("deserialize resp");
            assert_eq!(&back, resp);
        }
    }

    #[test]
    fn test_response_debug_redacts_proxy_token() {
        let resp = AiSandboxResponse::Registered {
            egress_proxy_addr: "127.0.0.1:9000".to_string(),
            proxy_token: "super-secret-ipc-token".to_string(),
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("<redacted>"), "got {dbg}");
        assert!(!dbg.contains("super-secret-ipc-token"), "leaked: {dbg}");
    }

    #[test]
    fn test_apply_managed_snapshot_clamps_tighten_only() {
        let mut local = PolicyManifest::default();
        local.network_policies.insert(
            "api".to_string(),
            NetworkRule {
                name: Some("api".to_string()),
                endpoints: vec![
                    EndpointRule {
                        host: "sub.example.com".to_string(),
                        port: 443,
                        allow_private: true,
                    },
                    EndpointRule {
                        host: "blocked.evil.com".to_string(),
                        port: 443,
                        allow_private: false,
                    },
                ],
                binaries: vec![
                    BinaryRule {
                        path: "/usr/bin/curl".to_string(),
                    },
                    BinaryRule {
                        path: "/usr/bin/wget".to_string(),
                    },
                ],
            },
        );
        local.filesystem_policy.read_write = vec!["/workspace".to_string(), "/etc".to_string()];
        local.filesystem_policy.read_only = vec!["/usr".to_string(), "/opt/extra".to_string()];
        local.filesystem_policy.deny = vec!["/local-secret".to_string()];
        local.resources.cpus = 8;
        local.resources.mem_mib = 8192;
        local.gvisor.enforce_tls_sni = false;
        local.env.pass_through = vec!["TERM".to_string(), "AWS_SECRET".to_string()];
        local.credentials.insert(
            "anthropic".to_string(),
            CredentialRule {
                secret_key: "k".to_string(),
                upstream_url: "https://api.anthropic.com".to_string(),
                inject_header: "x-api-key".to_string(),
                inject_prefix: String::new(),
                env_var: None,
                base_url_env: None,
                base_url_suffix: String::new(),
                allow_private: false,
                binaries: Vec::new(),
            },
        );
        local.credentials.insert(
            "disallowed".to_string(),
            CredentialRule {
                secret_key: "k2".to_string(),
                upstream_url: "https://other.example.com".to_string(),
                inject_header: "Authorization".to_string(),
                inject_prefix: "Bearer ".to_string(),
                env_var: None,
                base_url_env: None,
                base_url_suffix: String::new(),
                allow_private: false,
                binaries: Vec::new(),
            },
        );
        local.mcp_servers.insert(
            "github".to_string(),
            McpServerRule {
                transport: "http".to_string(),
                enabled: true,
                url: Some("https://api.github.com".to_string()),
                command: None,
                args: Vec::new(),
                headers: BTreeMap::new(),
                auth: Default::default(),
                allow_private: false,
                readonly: true,
                agents: Vec::new(),
                env_pass_through: Vec::new(),
                isolation: Default::default(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
            },
        );
        local.mcp_servers.insert(
            "extra_mcp".to_string(),
            McpServerRule {
                transport: "http".to_string(),
                enabled: true,
                url: Some("https://extra.example.com".to_string()),
                command: None,
                args: Vec::new(),
                headers: BTreeMap::new(),
                auth: Default::default(),
                allow_private: false,
                readonly: true,
                agents: Vec::new(),
                env_pass_through: Vec::new(),
                isolation: Default::default(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
            },
        );
        local.playwright = PlaywrightPolicy {
            enabled: true,
            allow_cidrs: vec!["127.0.0.1/32".to_string(), "10.0.0.0/8".to_string()],
            allow_fqdns: vec!["app.example.com".to_string(), "other.test".to_string()],
            allow_ports: vec![80, 443, 8080],
            deny_cidrs: vec!["169.254.169.254/32".to_string()],
            binaries: Vec::new(),
        };

        let mut snapshot = AiSandboxPolicySnapshot {
            policy: AiSandboxEffectivePolicy {
                version: 1,
                network: AiSandboxNetworkPolicy {
                    endpoints: vec![AiSandboxEndpointRule {
                        host: "*.example.com".to_string(),
                        port: 443,
                        binaries: vec!["/usr/bin/curl".to_string()],
                        allow_private: false,
                    }],
                },
                filesystem: AiSandboxFilesystemPolicy {
                    read_only: vec!["/usr".to_string(), "/workspace/.git/hooks".to_string()],
                    read_write: vec!["/workspace".to_string()],
                    deny: vec!["/managed-deny".to_string()],
                    protect_git_hooks: true,
                    ceilings: Vec::new(),
                },
                env: AiSandboxEnvPolicy {
                    pass_through: vec!["TERM".to_string()],
                },
                credentials: vec!["anthropic".to_string()],
                mcp_servers: vec!["github".to_string()],
                plugins: Vec::new(),
                harnesses: Vec::new(),
                resources: AiSandboxResourceLimits {
                    cpus: 2,
                    mem_mib: 2048,
                    pids_max: 512,
                    nofile: 4096,
                },
                gvisor: AiSandboxGvisorControls {
                    enforce_tls_sni: true,
                    enforce_binary_identity: true,
                    guest_landlock: true,
                },
                playwright: AiSandboxPlaywrightPolicy {
                    enabled: true,
                    allow_cidrs: vec!["127.0.0.1/32".to_string()],
                    allow_fqdns: vec!["*.example.com".to_string()],
                    allow_ports: vec![443, 8443],
                    deny_cidrs: vec!["10.10.0.0/16".to_string()],
                },
            },
            etag: Some("etag".to_string()),
            managed: false,
            allow_new_sandboxes: true,
            deny_reason: None,
            stop_sandbox_ids: Vec::new(),
            flags: AiSandboxResolvedFlags::default(),
            runtime_path: None,
            daemon_version: "0.2.0".to_string(),
            daemon_pid: 1,
        };

        // Unmanaged returns local unchanged.
        let unmanaged = apply_managed_snapshot_to_manifest(&local, &snapshot).expect("unmanaged");
        assert_eq!(unmanaged, local);

        // Managed clamps everything tightly.
        snapshot.managed = true;
        let clamped = apply_managed_snapshot_to_manifest(&local, &snapshot).expect("managed");
        assert_eq!(clamped.network_policies.len(), 1);
        let api = &clamped.network_policies["api"];
        assert_eq!(api.endpoints.len(), 1);
        assert_eq!(api.endpoints[0].host, "sub.example.com");
        assert!(!api.endpoints[0].allow_private);
        assert_eq!(api.binaries.len(), 1);
        assert_eq!(api.binaries[0].path, "/usr/bin/curl");

        assert_eq!(clamped.filesystem_policy.read_write, vec!["/workspace"]);
        assert_eq!(
            clamped.filesystem_policy.read_only,
            vec!["/usr", "/workspace/.git/hooks"]
        );
        assert_eq!(
            clamped.filesystem_policy.deny,
            vec!["/local-secret", "/managed-deny"]
        );
        assert_eq!(clamped.resources.cpus, 2);
        assert_eq!(clamped.resources.mem_mib, 2048);
        assert_eq!(clamped.resources.pids_max, 512);
        assert_eq!(clamped.resources.nofile, 4096);
        assert!(clamped.gvisor.enforce_tls_sni);
        assert_eq!(clamped.env.pass_through, vec!["TERM"]);
        assert_eq!(
            clamped.credentials.keys().cloned().collect::<Vec<_>>(),
            vec!["anthropic"]
        );
        assert_eq!(
            clamped.mcp_servers.keys().cloned().collect::<Vec<_>>(),
            vec!["github"]
        );
        assert!(clamped.playwright.enabled);
        assert_eq!(clamped.playwright.allow_cidrs, vec!["127.0.0.1/32"]);
        assert_eq!(clamped.playwright.allow_fqdns, vec!["app.example.com"]);
        assert_eq!(clamped.playwright.allow_ports, vec![443]);
        assert_eq!(
            clamped.playwright.deny_cidrs,
            vec!["10.10.0.0/16", "169.254.169.254/32"]
        );

        // Managed playwright disabled stays disabled even when local enables it.
        snapshot.policy.playwright.enabled = false;
        let pw_off = apply_managed_snapshot_to_manifest(&local, &snapshot).expect("pw off");
        assert!(!pw_off.playwright.enabled);
        assert!(pw_off.playwright.allow_cidrs.is_empty());
        assert!(pw_off.playwright.allow_fqdns.is_empty());
        assert!(pw_off.playwright.allow_ports.is_empty());

        // Refuses new sandboxes when allow_new_sandboxes is false.
        snapshot.allow_new_sandboxes = false;
        snapshot.deny_reason = Some("corrupt_policy".to_string());
        let err = apply_managed_snapshot_to_manifest(&local, &snapshot).expect_err("denied");
        assert_eq!(err, "corrupt_policy");
    }

    #[test]
    fn test_feature_flags_from_resolved_maps_all_20_fields() {
        let all_on = AiSandboxResolvedFlags::default();
        let ff_on = feature_flags_from_resolved(&all_on);
        assert_eq!(ff_on.flags.len(), 20);
        assert!(ff_on.flags.values().all(|v| !*v));
        assert!(ff_on.sni_check_enabled());
        assert!(ff_on.git_cred_enabled());

        let all_off = AiSandboxResolvedFlags {
            sni_check: false,
            binary_check: false,
            guest_landlock: false,
            plugins: false,
            mcp_isolation: false,
            hot_reload: false,
            auto_install: false,
            landlock: false,
            seatbelt: false,
            guest_userns: false,
            kube_proxy: false,
            git_cred: false,
            git_sign: false,
            mcp_gateway: false,
            persistent_sessions: false,
            orca_bot_bridge: false,
            git_parent_mount: false,
            host_rootfs: false,
            vault_injection: false,
            pty: false,
        };
        let ff_off = feature_flags_from_resolved(&all_off);
        assert_eq!(ff_off.flags.len(), 20);
        assert!(ff_off.flags.values().all(|v| *v));
        assert!(!ff_off.sni_check_enabled());
        assert!(!ff_off.binary_check_enabled());
        assert!(!ff_off.guest_landlock_enabled());
        assert!(!ff_off.plugins_enabled());
        assert!(!ff_off.mcp_isolation_enabled());
        assert!(ff_off.is_disabled(FLAG_DISABLE_HOT_RELOAD));
        assert!(ff_off.is_disabled(FLAG_DISABLE_AUTO_INSTALL));
        assert!(!ff_off.landlock_enabled());
        assert!(!ff_off.seatbelt_enabled());
        assert!(!ff_off.guest_userns_enabled());
        assert!(!ff_off.kube_proxy_enabled());
        assert!(!ff_off.git_cred_enabled());
        assert!(!ff_off.git_sign_enabled());
        assert!(!ff_off.mcp_gateway_enabled());
        assert!(!ff_off.persistent_sessions_enabled());
        assert!(!ff_off.orca_bot_bridge_enabled());
        assert!(!ff_off.git_parent_mount_enabled());
        assert!(!ff_off.host_rootfs_enabled());
        assert!(!ff_off.vault_injection_enabled());
        assert!(!ff_off.pty_enabled());
    }

    #[cfg(unix)]
    #[test]
    fn test_send_ai_sandbox_request_roundtrip_and_oversized_error() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let tmp =
            std::env::temp_dir().join(format!("penguin-ai-sb-ipc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let sock = tmp.join("ipc.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read req");
            let req: AiSandboxRequest = serde_json::from_str(&line).expect("decode req");
            assert_eq!(req, AiSandboxRequest::Ping);
            let resp = AiSandboxResponse::Pong {
                version: "0.2.0".to_string(),
                pid: 777,
                active_sandboxes: 1,
                managed: false,
                runtime_installed: true,
                policy_etag: None,
            };
            let mut writer = stream;
            let mut buf = serde_json::to_vec(&resp).expect("encode resp");
            buf.push(b'\n');
            writer.write_all(&buf).expect("write resp");
            writer.flush().expect("flush");
        });

        let got = send_ai_sandbox_request(&sock, &AiSandboxRequest::Ping).expect("send");
        assert!(matches!(got, AiSandboxResponse::Pong { pid: 777, .. }));
        handle.join().expect("join");

        let oversized = AiSandboxRequest::CheckFsAccess {
            path: "a".repeat(MAX_AI_SANDBOX_IPC_LINE_BYTES),
        };
        let err = send_ai_sandbox_request(&sock, &oversized).expect_err("oversized must fail");
        assert!(err.contains("exceeds max line size"), "got {err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
